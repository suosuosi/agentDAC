"""agentdac v3 API 服务入口：操作代理模型（设备级三道门）。

三认证域：
  /v1  agent（client token；设备验证码开关决定开会话是否要 TOTP）
  /mcp MCP Streamable HTTP（同 /v1 权限模型，AI 客户端自动发现工具）
  /ui  人类（admin 密码 [+TOTP]）
  CLI  本地控制台（docker exec：TOTP 注册/轮换、init、sweep）
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import tarfile
import time
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

from .audit import AuditLog
from .config import CONFIG_VERSION, Config, load_config, verify_token_sha
from .drivers import (DRIVER_CLASSES, FULL_GRANT_DRIVERS, create_driver,
                      create_exec_driver)
from .mcp_server import create_mcp_router
from .ops import Clients, OpCatalog, SelfProtectViolation, raw_op_name
from .secrets_io import (SecretsCryptoError, ensure_zone_crypto, read_secret_text,
                         with_plaintext, write_secret_text)
from .security import LoginLockout, SignedCookie, new_hex
from .sessions import SessionError, SessionManager
from .store import GrantsStore, GrantNotFound
from .totp import TotpError, TotpVerifier
from .recovery import startup_recovery, reaper_loop

VERSION = "3.2.2"


def secrets_dir() -> Path:
    return Path(os.environ.get("AGENTDAC_KEYS_DIR", "/keys"))


def pub_dir() -> Path:
    """公钥区（非秘密）：与私钥区彻底分开。"""
    return Path(os.environ.get("AGENTDAC_PUB_DIR", "/pub"))


def pub_path(priv_path: str | Path) -> Path:
    """/keys/devices/<n>/broker_key → /pub/devices/<n>/broker_key.pub"""
    priv = Path(priv_path)
    rel = str(priv).replace(str(secrets_dir()), "", 1).lstrip("/")
    return pub_dir() / (rel + ".pub")

FRESH_CONFIG = {
    "config_version": CONFIG_VERSION,
    "listen": "0.0.0.0:8929",
    "totp": {"enabled": True, "window": 1, "lockout": {"fails": 5, "seconds": 600}},
    "quotas": {"sessions_per_day": 20},
    "default_ttl_minutes": 15,
    "self_protect": {"data_host_path": "/opt/agentdac-data",
                     "container_name": "agentdac"},
    "clients": [], "ops": [], "devices": [],
}
EXEC_TIMEOUT = 10
EXEC_MAX_BYTES = 256 * 1024


class ApiError(HTTPException):
    """统一错误体：{"error": code, ...extra}"""

    def __init__(self, status_code: int, error: str, **extra):
        super().__init__(status_code=status_code)
        self.error = error
        self.extra = extra


class SessionRequest(BaseModel):
    device: str
    type: str  # read | write


class ExecRequest(BaseModel):
    session_id: str = ""
    op: str
    params: dict = {}


class GrantRequest(BaseModel):
    device: str
    ttl_minutes: int | None = None


class RevokeRequest(BaseModel):
    device: str


def migrate_config_v3(raw: dict) -> dict:
    """v2→v3 程序化迁移：设备补三道门字段 + 版本号（幂等）。"""
    raw["config_version"] = CONFIG_VERSION
    for d in raw.get("devices", []):
        d.setdefault("cmd_mode", "whitelist")
        d.setdefault("blacklist", [])
        tm = d.get("time_minutes", 5)
        d["time_minutes"] = None if tm is None else int(tm)
    for c in raw.get("clients", []):
        c.pop("max_session_ttl", None)  # v3 废弃 client 级窗口时长
    return raw


class AppState:
    """可热重载的运行组件容器（UI 配置修改后 reload）。"""

    def __init__(self, data: Path, enable_reaper: bool):
        self.data = data
        self.enable_reaper = enable_reaper
        self.reaper_task = None
        self.sessions = SessionManager()          # 内存态，重启即清（fail-safe closed）
        self.admin_lockout = LoginLockout()
        self.bootstrap()
        self.load()

    def bootstrap(self) -> None:
        """首启动自举 + 密钥迁移（v2.x → v3）+ 配置自愈。"""
        sk = secrets_dir()
        sk.mkdir(parents=True, exist_ok=True)
        os.chmod(sk, 0o700)
        # 迁移种子包（部署脚本 create→注入→start；启动侧短等待防竞态）
        seed_tar = Path("/tmp/agentdac-seed.tar")
        consumed = sk / ".seed-consumed"
        if not consumed.exists():
            wait_s = max(0, int(os.environ.get("AGENTDAC_SEED_WAIT", "3")))
            for _ in range(wait_s):
                if seed_tar.exists():
                    break
                time.sleep(1)
        if seed_tar.exists() and not consumed.exists():
            with tarfile.open(seed_tar) as t:
                members = t.getmembers()
                tops = {m.name.split("/")[0] for m in members}
                if {"data", "keys", "pub"} & tops:
                    # 三区种子包：data→配置审计 keys→私钥区 pub→公钥区
                    for m in members:
                        top = m.name.split("/")[0]
                        if top not in ("data", "keys", "pub"):
                            continue
                        rel = m.name[len(top) + 1:]
                        if not rel:
                            continue
                        m.name = rel
                        dest = self.data if top == "data" else (
                            pub_dir() if top == "pub" else sk)
                        t.extract(m, dest, filter="data")
                else:
                    t.extractall(sk, filter="data")   # 旧式：仅密钥区
            consumed.write_text(time.strftime("%Y%m%d-%H%M%S"), encoding="utf-8")
            try:
                seed_tar.unlink()
            except PermissionError:
                pass  # 粘滞位限制：无法删除 root 注入文件，无碍（标记已防重复解包）
        # 公钥自愈：私钥在而公钥缺（容器重建/打捞丢公钥区）→ 从私钥派生
        # （经 with_plaintext 取明文副本：私钥区已加密时同样可自愈）
        dev_keys = sk / "devices"
        if dev_keys.exists():
            for keyf in dev_keys.glob("*/broker_key"):
                pubf = pub_dir() / "devices" / keyf.parent.name / (keyf.name + ".pub")
                if not pubf.exists():
                    try:
                        import subprocess as _sp
                        pubf.parent.mkdir(parents=True, exist_ok=True)
                        with with_plaintext(keyf) as plain:
                            _r = _sp.run(["ssh-keygen", "-y", "-f", str(plain)],
                                         capture_output=True, text=True, timeout=10)
                        if _r.returncode == 0 and _r.stdout.strip():
                            pubf.write_text(_r.stdout.strip() + "\n", encoding="utf-8")
                    except Exception:
                        pass
        # v2.1.x 及更早：密钥在挂载卷 /data → 迁入容器内层
        for rel in ("ca", "devices", "tls", "totp.secret", "admin_secret"):
            src, dst = self.data / rel, sk / rel
            if src.exists() and not dst.exists():
                if src.is_dir():
                    shutil.copytree(src, dst)
                else:
                    shutil.copy2(src, dst)
        # 私钥区落盘加密（v3.2）：设了 AGENTDAC_SECRETS_PASSPHRASE → 全区密文化；
        # 未设而区已密 → fail-closed 拒启；错口令 → fail-fast（ SecretsCryptoError ）
        zone = ensure_zone_crypto(sk)
        if zone != "empty":
            print(f"[bootstrap] 私钥区落盘加密: {'已开启（AES-256-GCM）' if zone == 'encrypted' else '未开启（明文，总览页有横幅提醒）'}")
        # 配置自愈：损坏 → 先尝试修复已知损伤 → 仍坏则备份并出厂重建
        cfgp = self.data / "config.json"
        if not cfgp.exists():
            skeleton = dict(FRESH_CONFIG)
            skeleton["self_protect"] = {
                "data_host_path": os.environ.get(
                    "AGENTDAC_DATA_HOST_PATH", "/opt/agentdac-data"),
                "container_name": os.environ.get(
                    "AGENTDAC_CONTAINER_NAME", "agentdac")}
            cfgp.write_text(json.dumps(skeleton, ensure_ascii=False, indent=2),
                            encoding="utf-8")
            os.chmod(cfgp, 0o600)
        try:
            json.loads(cfgp.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            corrupt = cfgp.read_text(encoding="utf-8")
            # 已知损伤修复：部署脚本 sed 曾把版本号误插进首个含 /data/ 的行
            repaired = corrupt.replace(
                '"cert": ""config_version": 2,\n  "listen": "/keys/tls/broker.crt",',
                '"cert": "/keys/tls/broker.crt",')
            try:
                json.loads(repaired)
            except json.JSONDecodeError:
                repaired = ""
            if repaired:
                cfgp.write_text(repaired, encoding="utf-8")
                os.chmod(cfgp, 0o600)
                state_backup = self.data / f"config.corrupt-{time.strftime('%Y%m%d-%H%M%S')}.json"
                state_backup.write_text(corrupt, encoding="utf-8")
            else:
                bak = self.data / f"config.corrupt-{time.strftime('%Y%m%d-%H%M%S')}.json"
                bak.write_text(corrupt, encoding="utf-8")
                skeleton = dict(FRESH_CONFIG)
                skeleton["self_protect"] = {
                    "data_host_path": os.environ.get(
                        "AGENTDAC_DATA_HOST_PATH", "/opt/agentdac-data"),
                    "container_name": os.environ.get(
                        "AGENTDAC_CONTAINER_NAME", "agentdac")}
                cfgp.write_text(json.dumps(skeleton, ensure_ascii=False, indent=2),
                                encoding="utf-8")
                os.chmod(cfgp, 0o600)
        # 版本迁移 + 旧密钥路径改写 /data→/keys（程序化，不依赖外部 sed）
        raw = json.loads(cfgp.read_text(encoding="utf-8"))
        changed = False
        raw = migrate_config_v3(raw)   # 版本号在此统一写入
        for d in raw.get("devices", []):
            for k, v in list(d.get("params", {}).items()):
                if isinstance(v, str) and v.startswith("/data/"):
                    d["params"][k] = "/keys/" + v[len("/data/"):]
                    changed = True
        tls = raw.get("tls")
        if isinstance(tls, dict):
            for k, v in list(tls.items()):
                if isinstance(v, str) and v.startswith("/data/"):
                    tls[k] = "/keys/" + v[len("/data/"):]
                    changed = True
        if changed:
            cfgp.write_text(json.dumps(raw, ensure_ascii=False, indent=2),
                            encoding="utf-8")
            os.chmod(cfgp, 0o600)

    def load(self) -> None:
        self.cfg: Config = load_config(self.data / "config.json")
        self.audit = AuditLog(self.data)
        self.store = GrantsStore(self.data / "grants.json")
        self.drivers = {n: create_driver(d) for n, d in self.cfg.devices.items()}
        # 逃逸舱驱动实例（设备配置了 escape_driver 才有）
        self.escape_drivers: dict[str, object] = {}
        for n, d in self.cfg.devices.items():
            if d.escape_driver and d.escape_driver in DRIVER_CLASSES:
                self.escape_drivers[n] = DRIVER_CLASSES[d.escape_driver](d, d.params)
        # 恢复/回收用：主驱动 + 逃逸舱驱动合并
        self.recovery_drivers = {**self.drivers, **self.escape_drivers}
        secret_path = secrets_dir() / "totp.secret"
        self.verifier: TotpVerifier | None = None
        if self.cfg.totp.get("enabled", True) and secret_path.exists():
            self.verifier = TotpVerifier(
                read_secret_text(secret_path),
                window=int(self.cfg.totp.get("window", 1)),
                lockout_fails=int(self.cfg.totp.get("lockout", {}).get("fails", 5)),
                lockout_seconds=int(self.cfg.totp.get("lockout", {}).get("seconds", 600)),
            )
        self.clients = Clients(self.cfg.clients)
        sp = self.cfg.self_protect
        # 自保护清单：容器名 + 数据路径 + 运行时容器 ID（防 docker ps 查 ID 绕过）
        self.self_tokens = [t for t in (
            sp.get("container_name", "agentdac"),
            sp.get("data_host_path", "/opt/agentdac-data"),
            os.environ.get("HOSTNAME", "")) if t]
        self.catalog = OpCatalog(self.cfg.ops,
                                 data_host_path=sp.get("data_host_path",
                                     "/opt/agentdac-data"),
                                 container_name=sp.get("container_name", "agentdac"),
                                 extra_tokens=self.self_tokens)

    def admin_secret(self) -> str:
        path = secrets_dir() / "admin_secret"
        if not path.exists():
            write_secret_text(path, new_hex(32))
        return read_secret_text(path)

    def scoped_devices(self, client: dict) -> list:
        """按助手设备范围过滤的设备清单（修 /v1/status 信息泄漏）。"""
        allowed = client.get("devices", ["*"])
        return [d for d in self.cfg.devices.values()
                if "*" in allowed or d.name in allowed]

    def restart_reaper(self) -> None:
        if not self.enable_reaper:
            return
        if self.reaper_task is not None:
            self.reaper_task.cancel()
        self.reaper_task = asyncio.create_task(
            reaper_loop(self.cfg, self.recovery_drivers, self.store, self.audit))


def create_app(data_dir: str | None = None, *, enable_reaper: bool = True) -> FastAPI:
    data = Path(data_dir or os.environ.get("BROKER_DATA", "/data"))
    state = AppState(data, enable_reaper)

    # --- 依赖 ---
    def require_token(request: Request) -> dict:
        auth = request.headers.get("authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else None
        rec = verify_token_sha([c for c in state.clients.all() if c.get("token_sha256")], token)
        if rec is None:
            raise ApiError(401, "token_invalid")
        if not rec.get("enabled", False):
            raise ApiError(403, "client_disabled")
        return rec

    def require_totp(request: Request) -> None:
        if state.verifier is None:
            raise ApiError(503, "not_enrolled")
        code = request.headers.get("x-totp")
        try:
            state.verifier.verify(code)
        except TotpError as e:
            if e.code == "locked":
                raise ApiError(423, "locked", retry_after=e.retry_after)
            raise ApiError(401, e.code)

    def verify_totp_code(code: str | None) -> None:
        """设备验证码开关用：开会话时按设备需要校验。"""
        if state.verifier is None:
            raise ApiError(503, "not_enrolled")
        try:
            state.verifier.verify(code)
        except TotpError as e:
            if e.code == "locked":
                raise ApiError(423, "locked", retry_after=e.retry_after)
            raise ApiError(401, e.code)

    # --- 生命周期 ---
    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        state.audit.append({"event": "startup", "version": VERSION})
        if enable_reaper:
            await startup_recovery(state.cfg, state.recovery_drivers,
                                   state.store, state.audit)
            state.restart_reaper()
        try:
            yield
        finally:
            if state.reaper_task is not None:
                state.reaper_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await state.reaper_task

    app = FastAPI(title="agentDAC · 智能体设备门禁", version=VERSION, lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.broker = state

    @app.get("/favicon.ico")
    async def favicon():
        svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><text y="82" font-size="80">🚪</text></svg>'
        return Response(content=svg, media_type="image/svg+xml")

    @app.exception_handler(ApiError)
    async def api_error_handler(request: Request, exc: ApiError):
        return JSONResponse(status_code=exc.status_code,
                            content={"error": exc.error, **exc.extra})

    # --- 公共 ---
    @app.get("/healthz")
    async def healthz():
        return {"ok": True, "version": VERSION}

    # --- 设备真实连通探测（总览页/测试连接按钮用，无需 TOTP） ---
    def _probe(device) -> str:
        import socket
        try:
            with socket.create_connection((device.host, device.port), timeout=2):
                return "online"
        except Exception:
            return "offline"

    # --- 会话（v3：每设备一窗；设备验证码开关决定是否要 TOTP；时长=设备时间限制） ---
    @app.post("/v1/session")
    async def open_session(body: SessionRequest, request: Request,
                           client: dict = Depends(require_token)):
        if body.type not in ("read", "write"):
            raise ApiError(400, "bad_session_type")
        device = state.cfg.device(body.device)
        if device is None:
            raise ApiError(400, "unknown_device")
        if not device.enabled:
            raise ApiError(403, "device_disabled")
        allowed = client.get("devices", ["*"])
        if "*" not in allowed and device.name not in allowed:
            raise ApiError(403, "device_not_allowed")
        if device.totp_required:
            verify_totp_code(request.headers.get("x-totp"))
        limit = int(state.cfg.quotas.get("sessions_per_day", 20))
        try:
            rec = state.sessions.create(client["name"], device.name, body.type,
                                        device.window_ttl(), daily_limit=limit)
        except SessionError as e:
            if e.code == "session_exists":
                raise ApiError(409, "session_exists")
            raise ApiError(429, e.code)
        state.audit.append({"event": "session_open", "client": client["name"],
                            "device": device.name, "type": body.type,
                            "ttl_min": device.window_ttl(),
                            "expires": rec["expires"]})
        return {"session_id": rec["session_id"], "device": device.name,
                "type": rec["type"], "expires": rec["expires"],
                "ttl_minutes": device.window_ttl()}

    @app.get("/v1/session")
    async def session_status(request: Request, client: dict = Depends(require_token)):
        out = [s for s in state.sessions.all() if s["client"] == client["name"]]
        return {"sessions": out, "quota_used_today":
                state.sessions.quota_used_today(client["name"])}

    @app.post("/v1/session/close")
    async def close_session(body: dict, client: dict = Depends(require_token)):
        sid = body.get("session_id", "")
        try:
            state.sessions.get_for_client(sid, client["name"])
        except SessionError as e:
            # 过期会话：get 已顺带清尸，直接视为关闭成功（v3.2.2：此前报
            # session_expired 误导 agent 以为窗口还占着——实际早已放行新窗）
            if e.code == "session_expired":
                return {"closed": True, "was_expired": True}
            raise ApiError(404 if e.code != "session_owner_mismatch" else 403, e.code)
        state.sessions.close(sid)
        state.audit.append({"event": "session_close", "client": client["name"],
                            "session_id": sid, "reason": "manual"})
        return {"closed": True}

    # --- exec（操作代理核心，v3 三道门） ---
    @app.post("/v1/exec")
    async def exec_op(body: ExecRequest, client: dict = Depends(require_token)):
        op = state.catalog.get(body.op)
        if op is None:
            raise ApiError(404, "op_unknown")
        if not op.enabled:
            state.audit.append({"event": "exec_denied", "client": client["name"],
                                "op": op.name, "reason": "op_disabled"})
            raise ApiError(403, "op_disabled")
        device = state.cfg.device(op.device)
        if device is None or not device.enabled:
            raise ApiError(403, "device_disabled")
        # 白名单模式下自由命令不可用
        if op.raw and device.cmd_mode == "whitelist":
            raise ApiError(403, "raw_exec_disabled")
        # 门1：验证码或有效期任一开启 → 必须持有该设备的有效会话
        #   验证码开：开会话需手机码（有效期=窗口时长）
        #   验证码关但有效期开：免码开会话，窗口到期自动失效
        #   全关：直接执行
        if device.totp_required or device.time_minutes is not None:
            try:
                session = state.sessions.get_for_client(body.session_id,
                                                        client["name"])
            except SessionError as e:
                code = {"session_not_found": 404, "session_expired": 401,
                        "session_owner_mismatch": 403}.get(e.code, 401)
                raise ApiError(code, e.code)
            if session["device"] != op.device:
                raise ApiError(403, "device_not_in_session")
            if op.risk == "write" and session["type"] != "write":
                raise ApiError(403, "write_needs_write_session")
        try:
            state.clients.assert_can(client, op.device, op.name)
        except PermissionError as e:
            raise ApiError(403, str(e).split(":")[0])
        try:
            command = state.catalog.validate_and_render(op, body.params)
        except SelfProtectViolation as e:
            # 自保护拦截必须留痕（v3.2：此前静默 400 不落审计——被拒操作恰是最该留痕的）
            state.audit.append({"event": "exec_denied", "client": client["name"],
                                "op": op.name, "device": op.device,
                                "reason": "self_protect", "detail": str(e)[:200]})
            raise ApiError(403, "self_protect_violation", detail=str(e)[:300])
        except ValueError as e:
            raise ApiError(400, "param_invalid", detail=str(e)[:300])
        # 门2：黑名单模式 → 自由命令/模板命令都过黑名单
        if device.cmd_mode == "blacklist" and device.blacklist:
            hit = state.catalog.check_blacklist(command, device.blacklist)
            if hit:
                state.audit.append({"event": "exec_denied", "client": client["name"],
                                    "op": op.name, "device": op.device,
                                    "reason": "blacklisted", "rule": hit})
                raise ApiError(403, "blacklisted", detail=f"命中规则: {hit}")
        try:
            driver = create_exec_driver(device)
        except Exception as e:
            raise ApiError(400, "driver_no_exec", detail=str(e)[:200])
        started = time.monotonic()
        try:
            result = driver.exec(command, timeout=EXEC_TIMEOUT, max_bytes=EXEC_MAX_BYTES)
        except Exception as e:
            state.audit.append({"event": "exec", "client": client["name"],
                                "op": op.name, "device": op.device,
                                "params": body.params, "error": str(e)[:200]})
            raise ApiError(502, "driver_failed", detail=str(e)[:300])
        duration_ms = int((time.monotonic() - started) * 1000)
        state.audit.append({"event": "exec", "client": client["name"],
                            "session_id": body.session_id or "-", "op": op.name,
                            "device": op.device, "risk": op.risk,
                            "params": body.params, "rc": result["rc"],
                            "output_bytes": len(result["output"]),
                            "duration_ms": duration_ms})
        return {"rc": result["rc"], "output": result["output"],
                "stderr_tail": result.get("stderr_tail", ""),
                "duration_ms": duration_ms, "op": op.name, "device": op.device}

    # --- 逃逸舱：凭证签发（默认禁用，设备须 allow_full_grant；v3 UI 不露出） ---
    @app.post("/v1/grant", dependencies=[Depends(require_totp)])
    async def grant(body: GrantRequest, client: dict = Depends(require_token)):
        device = state.cfg.device(body.device)
        if device is None:
            raise ApiError(400, "unknown_device")
        if not device.enabled:
            raise ApiError(403, "device_disabled")
        if state.store.get(device.name) is not None:
            raise ApiError(409, "active_grant_exists")
        escape_name = device.escape_driver or (
            device.driver if device.driver in FULL_GRANT_DRIVERS else None)
        if not device.allow_full_grant or not escape_name \
                or escape_name not in DRIVER_CLASSES:
            state.audit.append({"event": "grant_denied", "client": client["name"],
                                "device": body.device,
                                "reason": "full_grant_disabled"})
            raise ApiError(403, "full_grant_disabled")
        drv = DRIVER_CLASSES[escape_name](device, device.params)
        ttl = device.ttl_minutes
        if body.ttl_minutes is not None:
            if body.ttl_minutes <= 0:
                raise ApiError(400, "ttl_invalid")
            ttl = min(body.ttl_minutes, device.ttl_minutes)
        try:
            cred = drv.grant(device, ttl)
        except Exception as e:
            raise ApiError(502, "driver_failed", detail=str(e)[:300])
        record = {
            "grant_id": cred.grant_id, "device": device.name,
            "driver": escape_name, "type": cred.type,
            "expires": cred.expires, "created": cred.expires,
            "pubkey_line": cred.pubkey_line, "temp_user": cred.temp_user,
            "key_fp": cred.key_fp,
        }
        try:
            state.store.add(record)
        except GrantExists:
            raise ApiError(409, "active_grant_exists")
        state.audit.append({"event": "grant", "client": client["name"],
                            "device": device.name, "driver": device.driver,
                            "ttl_min": ttl, "expires": cred.expires,
                            "grant_id": cred.grant_id, "key_fp": cred.key_fp})
        resp = {"type": cred.type, "grant_id": cred.grant_id,
                "device": device.name, "expires": cred.expires, "key_fp": cred.key_fp}
        if cred.type == "cert":
            resp.update({"key": cred.private_key, "cert": cred.certificate})
        elif cred.type == "key":
            resp.update({"key": cred.private_key, "user": cred.user})
        return resp

    @app.post("/v1/revoke", dependencies=[Depends(require_totp)])
    async def revoke(body: RevokeRequest, client: dict = Depends(require_token)):
        rec = state.store.get(body.device)
        if rec is None:
            raise ApiError(404, "no_active_grant")
        drv = state.recovery_drivers.get(body.device) or state.drivers.get(body.device)
        if drv is None:
            raise ApiError(400, "unknown_device")
        try:
            drv.revoke(state.cfg.device(body.device), rec)
        except Exception as e:
            raise ApiError(502, "driver_failed", detail=str(e)[:300])
        state.store.remove(body.device)
        state.audit.append({"event": "revoke", "client": client["name"],
                            "device": body.device, "reason": "manual",
                            "grant_id": rec.get("grant_id")})
        return {"revoked": True, "device": body.device}

    @app.get("/v1/ops", dependencies=[Depends(require_token)])
    async def list_ops(client: dict = Depends(require_token)):
        """agent 查询自己被允许的操作（含人话名/说明/设备三道门元数据）。"""
        import fnmatch
        out = []
        scoped = {d.name: d for d in state.scoped_devices(client)}
        for o in state.catalog.all():
            if not o["enabled"] or o["device"] not in scoped:
                continue
            full = f'{o["device"]}/{o["name"]}'
            patterns = client.get("allowed_ops", ["*"])
            if not any(fnmatch.fnmatch(full, p) or fnmatch.fnmatch(o["name"], p)
                       for p in patterns):
                continue
            dev = scoped[o["device"]]
            out.append({"op": o["name"], "device": o["device"], "label": o["label"],
                        "desc": o["desc"], "risk": o["risk"],
                        "params": o["params"], "raw": o["raw"],
                        "needs_totp": dev.totp_required,
                        "window_minutes": dev.time_minutes,
                        "cmd_mode": dev.cmd_mode})
        return {"ops": out,
                "devices": [{"name": d.name, "display": d.display,
                             "totp_required": d.totp_required,
                             "time_minutes": d.time_minutes,
                             "cmd_mode": d.cmd_mode}
                            for d in scoped.values() if d.enabled]}

    @app.get("/v1/status", dependencies=[Depends(require_token)])
    async def status(client: dict = Depends(require_token)):
        allowed = client.get("devices", ["*"])
        active = [{"device": d, "type": r.get("type"), "expires": r.get("expires"),
                   "grant_id": r.get("grant_id")}
                  for d, r in state.store.all().items()
                  if "*" in allowed or d in allowed]
        sessions = [s for s in state.sessions.all() if s["client"] == client["name"]]
        return {"version": VERSION,
                "devices": [{"name": d.name, "display": d.display, "driver": d.driver,
                             "ttl_minutes": d.ttl_minutes, "enabled": d.enabled,
                             "allow_full_grant": d.allow_full_grant,
                             "totp_required": d.totp_required,
                             "time_minutes": d.time_minutes,
                             "cmd_mode": d.cmd_mode,
                             "probe": _probe(d) if d.enabled else "disabled"}
                            for d in state.scoped_devices(client)],
                "active_grants": active, "sessions": sessions,
                "quota_used_today": state.sessions.quota_used_today(client["name"])}

    @app.get("/v1/audit", dependencies=[Depends(require_token)])
    async def audit_endpoint(limit: int = 50, client: str | None = None):
        lines = state.audit.tail(max(1, min(limit, 500)))
        if client:
            lines = [l for l in lines if l.get("client") == client]
        return {"lines": lines}

    # --- 管理面 UI（人类，admin 密码域） ---
    from .ui import create_ui_router
    app.include_router(create_ui_router())

    # --- MCP Streamable HTTP（同 /v1 权限模型） ---
    app.include_router(create_mcp_router(version=VERSION))

    return app


def main() -> None:
    import uvicorn

    data = Path(os.environ.get("BROKER_DATA", "/data"))
    app = create_app(str(data))          # 唯一一次 AppState 初始化（含自举/迁移/自愈）
    cfg = app.state.broker.cfg
    ssl_args = {}
    if cfg.tls:
        from .secrets_io import prepare_tls_paths
        ssl_args = prepare_tls_paths(cfg.tls)   # 密文证书/私钥 → 明文临时副本（/dev/shm）
    uvicorn.run(app, host=cfg.listen_host, port=cfg.listen_port,
                log_level="info", **ssl_args)


if __name__ == "__main__":
    main()
