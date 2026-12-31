"""管理面 UI v3（人类域）：三页导航（总览/设备列表/操作记录）+ 弹窗操作流。

三域不变：/v1 agent（token+按设备 TOTP）· /ui 人类（admin 密码[+TOTP]）· CLI 本地。
设备列表页承载：设备表格（添加/安装/安全设置/命令控制/测试/编辑/删除）、
AI 助手管理、系统维护（备份导入导出/恢复出厂）。
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import socket
import time
from pathlib import Path
from urllib.parse import quote as _uq

import pyotp
from fastapi import APIRouter, Form, Request, UploadFile
from fastapi.responses import (FileResponse, HTMLResponse, JSONResponse,
                               RedirectResponse, Response)
from fastapi.templating import Jinja2Templates

from .bootstrap import BootstrapError, family_of, install_hint
from .config import CMD_MODES
from .device_templates import (DEVICE_TEMPLATES, all_templates, load_imported, templates_dir, tpl_to_json, validate_template_json)
import base64 as _b64
from .ops import OpCatalog, SelfProtectViolation, make_raw_op
from .secrets_io import (SecretsCryptoError, enabled as _secrets_encrypted,
                         ensure_zone_crypto, is_secret_file, read_secret,
                         read_secret_text, write_secret, write_secret_text)
from .security import (scrypt_hash, scrypt_verify, consteq, new_hex, new_token,
                       SignedCookie, sha256_hex)
from .sessions import iso as session_iso

TEMPLATES = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
COOKIE_NAME = "admin_s"
SESSION_TTL = 8 * 3600
BRAND = "智能体设备门禁 agentDAC"
# agent 操作域事件（操作记录页「分类筛选」用）：与 AI 助手/会话/凭证相关；
# 其余（设备/操作登记/备份/登录等）归入系统事件
AGENT_EVENTS = frozenset({"session_open", "session_close", "exec", "exec_denied",
                          "grant", "grant_denied", "revoke", "window_renewed",
                          "mcp_tool_error"})


def _secrets_dir() -> Path:
    return Path(os.environ.get("AGENTDAC_KEYS_DIR", "/keys"))


def pub_dir() -> Path:
    return Path(os.environ.get("AGENTDAC_PUB_DIR", "/pub"))


def _pub_path(keyp: str | Path) -> Path:
    """私钥路径 → 公钥区路径（/keys/…/broker_key → /pub/…/broker_key.pub）。"""
    priv = Path(keyp)
    rel = str(priv).replace(str(_secrets_dir()), "", 1).lstrip("/")
    return pub_dir() / (rel + ".pub")


def _totp_confirmed(state) -> bool:
    """已生成种子且主人完成扫码确认 → 才进入登录/设备门槛。"""
    return (_secrets_dir() / "totp.secret").exists() \
        and (_secrets_dir() / "totp.confirmed").exists()


def _probe(host: str, port: int) -> str:
    try:
        with socket.create_connection((host, port), timeout=2):
            return "online"
    except Exception:
        return "offline"


def _csrf(secret: str, sid: str) -> str:
    return hmac.new(secret.encode(), f"csrf|{sid}".encode(), hashlib.sha256).hexdigest()[:32]


def create_ui_router() -> APIRouter:
    router = APIRouter()

    # ---------- 辅助 ----------
    def _admin(request: Request) -> str | None:
        state = request.app.state.broker
        if state.cfg.admin is None:
            return None
        cookie = request.cookies.get(COOKIE_NAME)
        if not cookie:
            return None
        return SignedCookie(state.admin_secret(), COOKIE_NAME).verify(cookie)

    def _render(request: Request, template: str, admin_sid: str | None, **ctx):
        from .main import VERSION
        ctx.setdefault("request", request)
        ctx.setdefault("brand", BRAND)
        ctx.setdefault("admin_set", request.app.state.broker.cfg.admin is not None)
        ctx.setdefault("version", VERSION)
        ctx.setdefault("secrets_encrypted", _secrets_encrypted())
        if admin_sid:
            ctx.setdefault("csrf", _csrf(request.app.state.broker.admin_secret(),
                                         admin_sid))
        return TEMPLATES.TemplateResponse(request=request, name=template, context=ctx)

    def _guard_page(request: Request):
        state = request.app.state.broker
        if state.cfg.admin is None:
            return None, RedirectResponse("/ui/setup", status_code=303)
        sid = _admin(request)
        if sid is None:
            return None, RedirectResponse("/ui/login", status_code=303)
        return sid, None

    def _guard_post(request: Request, form, sid: str | None):
        state = request.app.state.broker
        if sid is None:
            return RedirectResponse("/ui/login", status_code=303)
        if not consteq(form.get("csrf", ""), _csrf(state.admin_secret(), sid)):
            return HTMLResponse("CSRF 校验失败", status_code=403)
        return None

    def _mutate_config(state, fn) -> None:
        """写配置 → 热重载；重载失败自动回滚文件（防把系统写死）。"""
        path = state.data / "config.json"
        backup = path.read_text(encoding="utf-8")
        try:
            raw = json.loads(backup)
            fn(raw)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(raw, ensure_ascii=False, indent=2),
                           encoding="utf-8")
            os.replace(tmp, path)
            state.load()
        except Exception:
            path.write_text(backup, encoding="utf-8")
            state.load()
            raise

    def _back(m: str | None = None, dev: str | None = None,
              msg: str | None = None, err: str | None = None,
              bind: int | None = None, handoff: str | None = None,
              base: str = "/ui/devices") -> RedirectResponse:
        q: list[str] = []
        if m:
            q.append(f"m={m}")
        if dev:
            q.append(f"dev={dev}")
        if bind:
            q.append("bind=1")
        if handoff:
            q.append("handoff=" + _uq(str(handoff)))
        if msg:
            q.append("msg=" + msg.replace("\n", " ")[:180])
        if err:
            q.append("err=" + err.replace("\n", " ")[:180])
        sep = "&".join(q)
        return RedirectResponse(base + ("?" + sep if sep else ""), status_code=303)

    def _device_rows(state) -> list[dict]:
        rows = []
        for d in state.cfg.devices.values():
            pub = ""
            key = d.params.get("broker_key", "")
            if key:
                pf = _pub_path(key)
                if pf.exists():
                    pub = pf.read_text().strip()
            ops = [{"name": o.name, "label": o.label, "desc": o.desc,
                    "risk": o.risk, "enabled": o.enabled, "raw": o.raw,
                    "template": o.template, "params": o.params}
                   for o in state.catalog.by_device(d.name)]
            rows.append({**d.__dict__, "blacklist": list(d.blacklist),
                         "pub": pub, "ops": ops,
            "family": (d.params or {}).get("family") or
                      {"mikrotik": "mikrotik", "openwrt": "openwrt",
                       "unraid": "unraid"}.get(d.params.get("template", "custom"), "linux"),
                         "last_test": d.params.get("last_test", ""),
                         "probe": _probe(d.host, d.port) if d.enabled else "disabled",
                         "template": d.params.get("template", "custom"),
                         "host_key_fp": d.params.get("host_key_fp", "")})
        return rows

    def _dev_data(rows: list[dict]) -> dict:
        """设备状态 → 前端弹窗渲染数据。"""
        return {r["name"]: {
            "name": r["name"], "display": r["display"], "host": r["host"],
            "port": r["port"], "user": r["user"], "template": r["template"],
            "pub": r["pub"], "totp": r["totp_required"],
            "family": r.get("family", "linux"),
            "time_on": r["time_minutes"] is not None,
            "time_min": r["time_minutes"] or 5,
            "cmd_mode": r["cmd_mode"], "blacklist": r["blacklist"],
            "ops": r["ops"], "enabled": r["enabled"]} for r in rows}

    def _host_port(state, request: Request | None = None) -> str:
        """真实访问地址：优先浏览器请求的 Host 头（如 192.168.1.10:8929），
        监听 0.0.0.0 时配置值不是可访问地址，不能交给 agent。"""
        if request is not None:
            h = request.headers.get("host")
            if h:
                return h
        lh = state.cfg.listen_host
        return f"{'' if lh in ('0.0.0.0', '::') else lh}:{state.cfg.listen_port}"

    def _mcp_cfg(host: str, token: str) -> str:
        return json.dumps({"mcpServers": {"agentdac": {
            "type": "http", "url": f"http://{host}/mcp",
            "headers": {"Authorization": f"Bearer {token}"}}}},
            ensure_ascii=False, indent=2)

    def _handoff_text(state, name: str, token: str, scope: list[str],
                      request: Request | None = None) -> str:
        host = _host_port(state, request)
        scope_text = "全部设备" if "*" in scope else "、".join(scope)
        return (
            f"你是家庭 AI 助手「{name}」。你的一切设备操作必须经由「智能体设备门禁」（agentDAC 网关）完成，"
            f"禁止尝试直接 SSH、直连设备或寻找其他途径。\n\n"
            f"## 接入\n- 网关地址: http://{host}\n"
            f"- 你的通行证: {token}\n"
            f"- 认证方式: 请求头 Authorization: Bearer <通行证>\n\n"
            f"## 你能做什么\n先调用 GET /v1/ops 查看你被允许的全部操作（含人话名、说明、参数格式）。\n"
            f"你的设备范围: {scope_text}。范围之外的设备与操作一律无权，不要猜测、不要重试。\n\n"
            f"## 怎么干活\n"
            f"① 开窗: 访问任一设备前先看该设备门槛（GET /v1/ops 的 needs_totp/window_minutes）。\n"
            f"   验证码设备: 向主人索取手机 6 位码后\n"
            f"   POST /v1/session  头 X-TOTP: <6位码>  体 {{\"device\":\"设备名\",\"type\":\"read\"}}（只读）\n"
            f"   或 {{\"type\":\"write\"}}（可修改），得到 session_id。\n"
            f"   仅有效期设备（needs_totp=false 但 window_minutes 有值）: 免码开窗，\n"
            f"   窗口到期自动关闭，到期前可请主人在后台续期。\n"
            f"② 执行操作: POST /v1/exec  体 {{\"session_id\":\"...\",\"op\":\"<操作名>\",\"params\":{{...}}}}\n"
            f"   （验证码与有效期均关闭的设备，可省略 session_id 直接执行）\n"
            f"③ 自查: GET /v1/status 查看自己的会话与当日配额。\n\n"
            f"## 纪律\n"
            f"- 只执行 /v1/ops 列出的操作；参数严格按说明中的格式传，不自造参数\n"
            f"- 写操作（risk=write）执行前，必须先向主人复述将要执行的内容并获得确认\n"
            f"- 验证码连错 5 次会锁 10 分钟：不确定就先问主人，绝不猜码\n"
            f"- 你的每一步操作都会被审计留痕，主人可在「操作记录」中随时查看")

    # ---------- 首次设置 ----------
    @router.get("/ui/setup", response_class=HTMLResponse)
    async def setup_page(request: Request):
        state = request.app.state.broker
        if state.cfg.admin is not None:
            return RedirectResponse("/ui/login", status_code=303)
        return _render(request, "setup.html", None, error=None)

    @router.post("/ui/setup", response_class=HTMLResponse)
    async def setup_post(request: Request, password: str = Form(""), confirm: str = Form("")):
        state = request.app.state.broker
        if state.cfg.admin is not None:
            return RedirectResponse("/ui/login", status_code=303)
        if len(password) < 8:
            return _render(request, "setup.html", None, error="密码至少 8 位")
        if password != confirm:
            return _render(request, "setup.html", None, error="两次输入不一致")
        salt = new_hex(16)

        def fn(raw):
            raw["admin"] = {"password_scrypt": scrypt_hash(password, salt),
                            "salt": salt, "totp_required": True}
        _mutate_config(state, fn)
        state.audit.append({"event": "admin_setup"})
        return RedirectResponse("/ui/login", status_code=303)

    # ---------- 登录 ----------
    @router.get("/ui/login", response_class=HTMLResponse)
    async def login_page(request: Request):
        state = request.app.state.broker
        if state.cfg.admin is None:
            return RedirectResponse("/ui/setup", status_code=303)
        return _render(request, "login.html", None,
                       error=None, totp_required=state.cfg.admin.get("totp_required", True),
                       totp_enrolled=_totp_confirmed(state),
                       locked=state.admin_lockout.locked,
                       retry_after=state.admin_lockout.retry_after)

    @router.post("/ui/login", response_class=HTMLResponse)
    async def login_post(request: Request, password: str = Form(""), totp: str = Form("")):
        state = request.app.state.broker
        admin = state.cfg.admin
        if admin is None:
            return RedirectResponse("/ui/setup", status_code=303)
        if state.admin_lockout.locked:
            return _render(request, "login.html", None,
                           error=f"已锁定，请 {state.admin_lockout.retry_after} 秒后再试",
                           totp_required=admin.get("totp_required", True),
                           totp_enrolled=_totp_confirmed(state),
                           locked=True, retry_after=state.admin_lockout.retry_after)
        ok = scrypt_verify(password, admin["salt"], admin["password_scrypt"])
        if ok and admin.get("totp_required", True) and _totp_confirmed(state):
            if state.verifier is None:
                pass
            elif not totp:
                ok = False
            else:
                try:
                    state.verifier.verify(totp)
                except Exception:
                    ok = False
        if not ok:
            state.admin_lockout.register_fail()
            state.audit.append({"event": "admin_login_failed"})
            return _render(request, "login.html", None, error="认证失败",
                           totp_required=admin.get("totp_required", True),
                           totp_enrolled=_totp_confirmed(state),
                           locked=state.admin_lockout.locked,
                           retry_after=state.admin_lockout.retry_after)
        state.admin_lockout.reset()
        sid = new_hex(16)
        resp = RedirectResponse("/ui", status_code=303)
        resp.set_cookie(COOKIE_NAME,
                        SignedCookie(state.admin_secret(), COOKIE_NAME).issue(sid, SESSION_TTL),
                        httponly=True, samesite="strict",
                        secure=request.url.scheme == "https",
                        max_age=SESSION_TTL)
        state.audit.append({"event": "admin_login"})
        return resp

    @router.post("/ui/logout")
    async def logout(request: Request):
        resp = RedirectResponse("/ui/login", status_code=303)
        resp.delete_cookie(COOKIE_NAME)
        return resp

    # ---------- 总览 ----------
    @router.get("/ui", response_class=HTMLResponse)
    async def dashboard(request: Request):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        devices = _device_rows(state)
        online = sum(1 for d in devices if d["enabled"] and d["probe"] == "online")
        active_sessions = state.sessions.all()
        today_exec = [l for l in state.audit.tail(500) if l.get("event") == "exec"]
        recent = today_exec[-5:][::-1]
        return _render(request, "dashboard.html", sid,
                       devices=devices, online=online,
                       sessions=active_sessions,
                       today_exec=len(today_exec),
                       clients=state.clients.all(),
                       recent=recent,
                       host=_host_port(state, request))

    # ---------- 设备列表（核心页） ----------
    @router.get("/ui/devices", response_class=HTMLResponse)
    async def devices_page(request: Request, m: str = "", dev: str = "",
                           msg: str = "", err: str = "", bind: int = 0):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        rows = _device_rows(state)
        now = time.time()
        active = [{"device": s["device"], "client": s["client"], "type": s["type"],
                   "expires": s["expires"]}
                  for s in state.sessions.all()
                  if s["expires"] is None or s["expires"] > now]
        return _render(request, "devices.html", sid,
                       devices=rows,
                       dev_data=_dev_data(rows),
                       sessions=active,
                       clients=state.clients.all(),
                       templates=all_templates(state.data),
                       imported_keys=list(load_imported(state.data)),
                       totp_bound=_totp_confirmed(state),
                       m=m, dev=dev, msg=msg, err=err, bind=bool(bind))

    # ---------- 活跃窗口轮询（设备页有效期列倒计时数据源） ----------
    @router.get("/ui/devices/sessions")
    async def devices_sessions(request: Request):
        sid, redirect = _guard_page(request)
        if redirect:
            return JSONResponse({"sessions": []}, status_code=401)
        state = request.app.state.broker
        now = time.time()
        out = [{"device": s["device"], "client": s["client"], "type": s["type"],
                "expires": s["expires"]}
               for s in state.sessions.all()
               if s["expires"] is None or s["expires"] > now]
        return JSONResponse({"sessions": out, "now": now})

    # ---------- agent 管理（独立页） ----------
    @router.get("/ui/assistants", response_class=HTMLResponse)
    async def assistants_page(request: Request, handoff: str = "",
                              msg: str = "", err: str = ""):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        quotas = int(state.cfg.quotas.get("sessions_per_day", 20))
        clients = [{**c, "used": state.sessions.quota_used_today(c["name"]),
                    "limit": quotas} for c in state.clients.all()]
        token_info = None
        if handoff:
            try:
                info = json.loads(base64.urlsafe_b64decode(handoff.encode()).decode())
                token_info = info
            except Exception:
                token_info = None
        return _render(request, "agents.html", sid,
                       clients=clients,
                       devices=_device_rows(state),
                       host=_host_port(state, request),
                       token_info=token_info, msg=msg, err=err)

    async def _assistants_back(msg=None, err=None, handoff=None):
        return _back(base="/ui/assistants", msg=msg, err=err, handoff=handoff)

    # ---------- 系统维护（独立页：备份/导入导出/恢复出厂/系统信息） ----------
    @router.get("/ui/maintenance", response_class=HTMLResponse)
    async def maintenance_page(request: Request, msg: str = "", err: str = ""):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        exp_dir = state.data / "exports"
        files = sorted(f.name for f in exp_dir.glob("*")
                       if f.suffix in (".enc", ".gz")) if exp_dir.exists() else []
        return _render(request, "maintenance.html", sid,
                       exports=files, host=_host_port(state, request),
                       version=request.app.version, msg=msg, err=err)

    @router.get("/ui/templates", response_class=HTMLResponse)
    async def templates_page(request: Request, m: str = "", msg: str = "", err: str = ""):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        return _render(request, "templates.html", sid,
                       templates=all_templates(state.data),
                       imported_keys=list(load_imported(state.data)),
                       m=m, msg=msg, err=err)

    @router.get("/ui/advanced")
    async def advanced_redirect():
        return RedirectResponse("/ui/maintenance", status_code=303)

    @router.get("/ui/permissions")
    async def permissions_redirect():
        return RedirectResponse("/ui/devices", status_code=303)

    @router.get("/ui/totp")
    async def totp_redirect():
        return RedirectResponse("/ui/devices", status_code=303)

    # ---------- 设备：添加 ----------
    @router.post("/ui/devices/add")
    async def devices_add(request: Request, template: str = Form(""), name: str = Form(""),
                          display: str = Form(""), host: str = Form(""),
                          port: int = Form(22), user: str = Form(""),
                          totp_required: str = Form("on"), csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        if template not in DEVICE_TEMPLATES:
            return _back(err="未知设备类型")
        name = name.strip()
        if not name:
            base = {"linux": "linux", "mikrotik": "router", "openwrt": "router",
                    "unraid": "nas", "custom": "dev"}.get(template, "dev")
            for _ in range(10):
                cand = f"{base}-{new_hex(2)}"
                if state.cfg.device(cand) is None:
                    name = cand
                    break
        host = host.strip()
        user = (user or "").strip() or DEVICE_TEMPLATES[template]["user"]
        if not all(ch.isalnum() or ch in "-_" for ch in name):
            return _back(err="内部标识只能含字母数字-_")
        if not host:
            return _back(err="地址不能为空")
        if not (1 <= port <= 65535):
            return _back(err="端口不合法")
        TPLS = all_templates(state.data)
        if template not in TPLS:
            return _back(err="未知设备类型模板")
        display = (display or "").strip() or name
        keydir = _secrets_dir() / "devices" / name
        keyp = keydir / "broker_key"
        pubf = _pub_path(keyp)
        if not keyp.exists():
            import subprocess
            import tempfile
            keydir.mkdir(parents=True, exist_ok=True)
            os.chmod(keydir, 0o700)
            # 生成经临时目录：私钥经 write_secret 落盘（配合私钥区落盘加密）
            with tempfile.TemporaryDirectory(prefix="agentdac-gen-") as td:
                tmpk = Path(td) / "broker_key"
                subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(tmpk),
                                "-C", f"agentdac-{name}"], check=True, capture_output=True)
                write_secret(keyp, tmpk.read_bytes())
                pubf.parent.mkdir(parents=True, exist_ok=True)
                os.chmod(pubf.parent, 0o755)
                pubf.write_bytes(tmpk.with_suffix(".pub").read_bytes())
        driver = "local-ssh" if template == "unraid" else "ssh-exec"
        _defaults = TPLS[template].get("defaults", {})

        def fn(raw):
            raw.setdefault("devices", [])
            raw["devices"] = [d for d in raw["devices"] if d.get("name") != name]
            raw["devices"].append({"name": name, "display": display, "host": host,
                                   "port": port, "user": user, "driver": driver,
                                   "template": template, "ttl_minutes": 15,
                                   "params": {"broker_key": str(keyp),
                                              "template": template,
                                              "family": TPLS[template].get("family", "linux")},
                                   "totp_required": totp_required == "on",
                                   "cmd_mode": _defaults.get("cmd_mode", "whitelist"),
                                   "blacklist": list(_defaults.get("blacklist", [])),
                                   "time_minutes": _defaults.get("time_minutes", 5),
                                   "enabled": True, "allow_full_grant": False})
            # v3.1：模板不再预置操作——操作一律经「命令控制」手工添加
            raw.setdefault("ops", [])
            raw["ops"] = [o for o in raw["ops"] if o.get("device") != name]
        try:
            _mutate_config(state, fn)
        except Exception as e:
            return _back(err=str(e)[:120])
        state.audit.append({"event": "device_added", "device": name,
                            "template": template})
        return _back(m="install", dev=name,
                     msg=f"设备「{display}」已添加，请安装公钥")

    # ---------- 设备类型模板（导入/导出/删除，人审后生效） ----------
    @router.post("/ui/templates/import")
    async def templates_import(request: Request, import_file: UploadFile = None,
                               csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        state = request.app.state.broker
        if import_file is None or not import_file.filename:
            return _back(err="未选择模板文件")
        try:
            raw = json.loads((await import_file.read()).decode("utf-8"))
        except Exception as e:
            return _back(err=f"JSON 解析失败: {str(e)[:120]}")
        errs = validate_template_json(raw)
        if errs:
            return _back(base="/ui/devices", m="tplm", err="；".join(errs)[:300])
        # 社区手写模板可能缺 defaults（校验不强制）——预览与导入前归一化，防预览页 500
        raw.setdefault("defaults", {"totp_required": True, "cmd_mode": "whitelist",
                                    "time_minutes": 5})
        payload = _b64.urlsafe_b64encode(
            json.dumps(raw, ensure_ascii=False).encode()).decode()
        rows = _device_rows(state)
        return _render(request, "template_preview.html", sid,
                       raw=raw, payload=payload, templates=all_templates(state.data),
                       dev_data=_dev_data(rows), totp_bound=_totp_confirmed(state))

    @router.post("/ui/templates/confirm")
    async def templates_confirm(request: Request, payload: str = Form(""), csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        try:
            raw = json.loads(_b64.urlsafe_b64decode(payload.encode()).decode())
        except Exception:
            return _back(err="模板数据损坏，请重新导入")
        errs = validate_template_json(raw)
        if errs:
            return _back(err="；".join(errs)[:300])
        tid = raw["template_id"]
        tdir = templates_dir(state.data)
        tdir.mkdir(parents=True, exist_ok=True)
        (tdir / f"{tid}.json").write_text(
            json.dumps(raw, ensure_ascii=False, indent=2), encoding="utf-8")
        state.audit.append({"event": "template_imported", "template": tid,
                            "ops": len(raw.get("ops", []))})
        return _back(m="tplm", msg=f"模板「{raw.get('name', tid)}」已导入（{len(raw.get('ops', []))} 条操作）")

    @router.get("/ui/templates/export")
    async def templates_export(request: Request, id: str = ""):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        tpls = all_templates(state.data)
        if id not in tpls:
            return HTMLResponse("模板不存在", status_code=404)
        raw = tpl_to_json(id, tpls[id]) if id in DEVICE_TEMPLATES else \
            {**{k: v for k, v in tpls[id].items()
                if k in ("template_id", "version", "name", "icon", "desc",
                         "family", "defaults", "ops")},
             "template_id": id, "builtin": False}
        fn = f"agentdac-template-{id}.json"
        return Response(content=json.dumps(raw, ensure_ascii=False, indent=2),
                        media_type="application/json",
                        headers={"Content-Disposition": f"attachment; filename={fn}"})

    @router.post("/ui/templates/del")
    async def templates_del(request: Request, id: str = Form(""), csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        if id in DEVICE_TEMPLATES:
            return _back(err="内置模板不可删除")
        f = templates_dir(state.data) / f"{id}.json"
        if f.exists():
            f.unlink()
            state.audit.append({"event": "template_deleted", "template": id})
            return _back(m="tplm", msg=f"模板 {id} 已删除")
        return _back(err="模板不存在")

    # ---------- 设备：窗口续期（人从后台一键授权，agent 无需码） ----------
    @router.post("/ui/devices/renew")
    async def devices_renew(request: Request, name: str = Form(""), client: str = Form(""),
                            stype: str = Form("read"), csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        device = state.cfg.device(name)
        if device is None or not device.enabled:
            return _back(err="未知或已停用设备")
        if stype not in ("read", "write"):
            return _back(err="窗口类型必须是 read/write")
        if state.clients.get(client) is None:
            return _back(err="未知 agent")
        state.sessions.close_for_device(name)   # 续期=关旧窗开新窗
        limit = int(state.cfg.quotas.get("sessions_per_day", 20))
        try:
            rec = state.sessions.create(client, name, stype, device.window_ttl(),
                                        daily_limit=limit)
        except SessionError as e:
            return _back(err=f"续期失败: {e.code}")
        state.audit.append({"event": "window_renewed", "device": name,
                            "client": client, "type": stype,
                            "ttl_min": device.window_ttl(), "manual": True})
        return _back(dev=name, msg=f"已为「{client}」续期 {name} 窗口（{stype}，"
                                   f"{device.window_ttl() or '不限'}分钟）")

    @router.get("/ui/pub/download")
    async def pub_download(request: Request, name: str = ""):
        """下载设备公钥文件（.pub）——RouterOS/WinBox 导入需要文件而非文本。"""
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        device = state.cfg.device(name)
        if device is None:
            return HTMLResponse("未知设备", status_code=404)
        pf = _pub_path(device.params.get("broker_key", ""))
        if not pf.exists():
            return HTMLResponse("公钥尚未生成", status_code=404)
        fn = f"agentdac-{name}.pub"
        return FileResponse(pf, filename=fn,
                            headers={"Content-Disposition": f"attachment; filename={fn}"})

    # ---------- 设备：安装公钥（一次性密码自动安装） ----------
    @router.post("/ui/devices/install")
    async def devices_install(request: Request, name: str = Form(""),
                              password: str = Form(""), csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        device = state.cfg.device(name)
        if device is None:
            return _back(err="未知设备")
        key = device.params.get("broker_key", "")
        pf = _pub_path(key) if key else None
        if not key or pf is None or not pf.exists():
            return _back(m="install", dev=name, err="设备密钥缺失")
        pub = pf.read_text().strip()
        family = device.params.get("family") or family_of(
            device.params.get("template", "custom"))
        try:
            from .bootstrap import install_pubkey
            result = install_pubkey(device.host, device.port, device.user,
                                    password, pub, family, key)
        except BootstrapError as e:
            # 密码不落盘不进审计：只记事件与错误摘要（错误文本不含密码）
            state.audit.append({"event": "device_install_failed",
                                "device": name, "error": str(e)[:200]})
            return _back(m="install", dev=name, err=str(e)[:180])
        except Exception as e:  # 兜底：任何异常都不外泄密码
            state.audit.append({"event": "device_install_failed",
                                "device": name, "error": str(e)[:200]})
            return _back(m="install", dev=name, err=f"安装失败: {str(e)[:150]}")

        def fn(raw):
            for d in raw.get("devices", []):
                if d.get("name") == name:
                    d.setdefault("params", {})["host_key_fp"] = result["host_key_fp"]
        _mutate_config(state, fn)
        state.audit.append({"event": "device_installed", "device": name,
                            "host_key_fp": result["host_key_fp"][:32]})
        return _back(dev=name, msg=f"「{device.display}」公钥安装完成，密钥登录验证通过")

    # ---------- 设备：重新生成钥匙（/keys 丢失后的恢复入口） ----------
    @router.post("/ui/devices/regen")
    async def devices_regen(request: Request, name: str = Form(""), csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        device = state.cfg.device(name)
        if device is None:
            return _back(err="未知设备")
        keyp = device.params.get("broker_key", "")
        if not keyp:
            return _back(err="设备未配置密钥路径")
        keyp = Path(keyp)
        for f in (keyp, _pub_path(keyp)):
            f.unlink(missing_ok=True)
        keyp.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(keyp.parent, 0o700)
        try:
            import tempfile
            # 生成经临时目录：私钥经 write_secret 落盘（配合私钥区落盘加密）
            with tempfile.TemporaryDirectory(prefix="agentdac-gen-") as td:
                tmpk = Path(td) / "broker_key"
                subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(tmpk),
                                "-C", f"agentdac-{name}"], check=True, capture_output=True)
                write_secret(keyp, tmpk.read_bytes())
                pubf = _pub_path(keyp)
                pubf.parent.mkdir(parents=True, exist_ok=True)
                pubf.write_bytes(tmpk.with_suffix(".pub").read_bytes())
        except Exception as e:
            state.audit.append({"event": "device_key_regen_failed",
                                "device": name, "error": str(e)[:150]})
            return _back(err=f"钥匙重新生成失败: {str(e)[:120]}")
        state.audit.append({"event": "device_key_regenerated", "device": name})
        return _back(m="install", dev=name,
                     msg="新钥匙已生成——请继续安装：一键自动安装（输密码）或手动贴公钥")

    # ---------- 设备：编辑 ----------
    @router.post("/ui/devices/edit")
    async def devices_edit(request: Request, name: str = Form(""), host: str = Form(""),
                           port: int = Form(22), user: str = Form(""),
                           csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        if not host.strip() or not (1 <= port <= 65535) or not user.strip():
            return _back(err="编辑内容不合法")

        def fn(raw):
            for d in raw.get("devices", []):
                if d.get("name") == name:
                    d["host"], d["port"] = host.strip(), int(port)
                    d["user"] = user.strip()
        try:
            _mutate_config(state, fn)
        except Exception as e:
            return _back(err=str(e)[:120])
        state.audit.append({"event": "device_edited", "device": name})
        return _back(msg="设备信息已保存")

    # ---------- 设备：删除（级联 ops + 会话 + 活跃 grant） ----------
    @router.post("/ui/devices/del")
    async def devices_del(request: Request, name: str = Form(""), csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        if state.cfg.device(name) is None:
            return _back(err="未知设备")
        closed = state.sessions.close_for_device(name)
        grant = state.store.get(name)
        if grant is not None:
            drv = state.recovery_drivers.get(name)
            try:
                if drv is not None:
                    drv.revoke(state.cfg.device(name), grant)
            except Exception as e:
                state.audit.append({"event": "revoke_failed", "device": name,
                                    "error": str(e)[:150]})
            try:
                state.store.remove(name)
                state.audit.append({"event": "revoke", "device": name,
                                    "reason": "device_deleted",
                                    "grant_id": grant.get("grant_id")})
            except Exception:
                pass

        def fn(raw):
            raw["devices"] = [d for d in raw.get("devices", [])
                              if d.get("name") != name]
            raw["ops"] = [o for o in raw.get("ops", [])
                          if o.get("device") != name]
        try:
            _mutate_config(state, fn)
        except Exception as e:
            return _back(err=str(e)[:120])
        state.audit.append({"event": "device_deleted", "device": name,
                            "sessions_closed": len(closed)})
        return _back(msg=f"设备「{name}」已删除（关联会话 {len(closed)} 个已关闭）")
        return _back(msg=f"设备「{name}」已删除（含 {len(closed)} 个会话清理）")

    # ---------- 设备：启停 / 测试 ----------
    @router.post("/ui/devices/toggle")
    async def devices_toggle(request: Request, name: str = Form(""), csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad

        new_enabled = None

        def fn(raw):
            nonlocal new_enabled
            for d in raw.get("devices", []):
                if d.get("name") == name:
                    d["enabled"] = not d.get("enabled", True)
                    new_enabled = d["enabled"]
        _mutate_config(state, fn)
        state.audit.append({"event": "device_toggled", "device": name})
        return _back(msg=f"设备「{name}」已{'启用' if new_enabled else '禁用'}")

    @router.post("/ui/devices/test")
    async def devices_test(request: Request, name: str = Form(""), csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        device = state.cfg.device(name)
        if device is None:
            return _back(err="未知设备")
        try:
            from .drivers import create_exec_driver
            r = create_exec_driver(device).exec("echo __ok__", timeout=6)
            ok = r["rc"] == 0 and "__ok__" in r["output"]
            result = "ok" if ok else "auth"
        except Exception as e:
            m = str(e)
            result = "auth" if ("Authentic" in m or "denied" in m or "Authentication" in m) \
                else "net" if ("timed out" in m or "refused" in m or "unreachable" in m
                               or "Error reading" in m) else "fail"
            state.audit.append({"event": "device_test_failed", "device": name,
                                "error": m[:150]})
        if result == "ok":
            def fn(raw):
                for d in raw.get("devices", []):
                    if d.get("name") == name:
                        d.setdefault("params", {})["last_test"] = time.strftime(
                            "%Y-%m-%d %H:%M")
            try:
                _mutate_config(state, fn)
            except Exception:
                pass
        label = {"ok": "连接成功，密钥认证正常", "auth": "密钥认证失败（公钥未安装？）",
                 "net": "网络不通（超时/拒绝）", "fail": "连接失败"}.get(result, result)
        state.audit.append({"event": "device_test", "device": name, "result": result})
        return _back(dev=name,
                     msg=label if result == "ok" else None,
                     err=None if result == "ok" else label)

    # ---------- 设备：安全设置（三道门） ----------
    @router.post("/ui/devices/security")
    async def devices_security(request: Request, name: str = Form(""),
                               totp_required: str = Form(""),
                               time_on: str = Form(""), time_minutes: int = Form(5),
                               csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        if state.cfg.device(name) is None:
            return _back(err="未知设备")
        totp_on = totp_required == "on"
        tm = None if time_on != "on" else max(1, min(1440, int(time_minutes or 5)))
        need_bind = False

        def fn(raw):
            nonlocal need_bind
            for d in raw.get("devices", []):
                if d.get("name") == name:
                    d["totp_required"] = totp_on
                    d["time_minutes"] = tm
        # 开启验证码但全局种子未生成 → 自动生成（首次绑定引导）
        if totp_on and state.verifier is None:
            secret = pyotp.random_base32()
            write_secret_text(_secrets_dir() / "totp.secret", secret + "\n")
            state.load()
            state.audit.append({"event": "totp_generated"})
            need_bind = True
        try:
            _mutate_config(state, fn)
        except Exception as e:
            return _back(err=str(e)[:120])
        state.audit.append({"event": "device_security", "device": name,
                            "totp_required": totp_on, "time_minutes": tm})
        if totp_on and not _totp_confirmed(state):
            return _back(m="security", dev=name, bind=1,
                         msg="验证码已开启——请扫码完成绑定后生效")
        return _back(msg="安全设置已保存")

    @router.get("/ui/totp/qr", response_class=HTMLResponse)
    async def totp_qr(request: Request):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        secret_path = _secrets_dir() / "totp.secret"
        if not secret_path.exists():
            return HTMLResponse("尚未生成验证码种子。", status_code=404)
        secret = read_secret_text(secret_path).strip()
        uri = pyotp.TOTP(secret).provisioning_uri(name="agentdac",
                                                  issuer_name="agentDAC")
        import qrcode
        import qrcode.image.svg
        img = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage)
        return HTMLResponse(img.to_string().decode("utf-8"), media_type="image/svg+xml")

    @router.post("/ui/totp/confirm")
    async def totp_confirm(request: Request, code: str = Form(""), dev: str = Form(""),
                           csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        if state.verifier is None:
            return _back(err="尚未生成验证码种子")
        try:
            state.verifier.verify(code)
        except Exception:
            return _back(m="security", dev=dev or None, bind=1,
                         err="验证码不正确，请重试")
        marker = _secrets_dir() / "totp.confirmed"
        marker.write_text(time.strftime("%Y%m%d-%H%M%S"), encoding="utf-8")
        state.audit.append({"event": "totp_confirmed"})
        return _back(msg="验证码绑定完成，已生效")

    # ---------- 设备：命令控制（三态） ----------
    @router.post("/ui/devices/cmd")
    async def devices_cmd(request: Request, name: str = Form(""), mode: str = Form(""),
                          blacklist_text: str = Form(""), csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        if state.cfg.device(name) is None:
            return _back(err="未知设备")
        if mode not in CMD_MODES:
            return _back(err="未知命令模式")
        rules = [l.strip() for l in blacklist_text.splitlines() if l.strip()]

        def fn(raw):
            for d in raw.get("devices", []):
                if d.get("name") == name:
                    d["cmd_mode"] = mode
                    d["blacklist"] = rules
            # 黑名单/不限模式确保自由命令 op 存在
            if mode in ("off", "blacklist"):
                has_raw = any(o.get("device") == name and o.get("raw")
                              for o in raw.get("ops", []))
                if not has_raw:
                    raw.setdefault("ops", []).append(make_raw_op(name))
        try:
            _mutate_config(state, fn)
        except Exception as e:
            return _back(err=str(e)[:120])
        state.audit.append({"event": "device_cmd_mode", "device": name,
                            "mode": mode, "blacklist_rules": len(rules)})
        mode_label = {"off": "不限制", "blacklist": "黑名单模式", "whitelist": "白名单模式"}
        return _back(msg=f"命令控制已更新：{mode_label[mode]}")

    # ---------- 操作（白名单内容管理） ----------
    @router.post("/ui/ops/toggle")
    async def ops_toggle(request: Request, name: str = Form(""), csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        new_state = state.catalog.toggle(name)
        if new_state is None:
            return _back(err="未知操作")
        op_label = state.catalog.get(name).label if state.catalog.get(name) else name

        def fn(raw):
            for o in raw.get("ops", []):
                if o.get("name") == name:
                    o["enabled"] = new_state
        _mutate_config(state, fn)
        state.audit.append({"event": "op_toggled", "op": name, "enabled": new_state})
        op_label = state.catalog.get(name).label if state.catalog.get(name) else name
        return _back(msg=f"「{op_label}」已{'允许' if new_state else '拦截'}")

    @router.post("/ui/ops/add")
    async def ops_add(request: Request, device: str = Form(""), label: str = Form(""),
                      desc: str = Form(""), template: str = Form(""),
                      risk: str = Form("read"), params_text: str = Form(""),
                      csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        base = device.strip()
        name = f"{base}_custom_{new_hex(3)}"
        params = {}
        for line in params_text.splitlines():
            line = line.strip()
            if not line:
                continue
            if "=" not in line:
                return _back(m="cmd", dev=base, err="参数行格式：名称=正则")
            k, _, v = line.partition("=")
            params[k.strip()] = v.strip()
        new_raw = {"name": name, "device": base, "template": template,
                   "risk": risk, "label": (label or "自定义操作").strip(),
                   "desc": desc.strip(), "enabled": True, "params": params}
        try:
            merged = OpCatalog(state.cfg.ops + [new_raw],
                               data_host_path=state.cfg.self_protect.get(
                                   "data_host_path", "/opt/agentdac-data"),
                               container_name=state.cfg.self_protect.get(
                                   "container_name", "agentdac"))
            merged.get(name)
        except (SelfProtectViolation, ValueError) as e:
            state.audit.append({"event": "op_add_rejected", "error": str(e)[:200]})
            return _back(m="cmd", dev=base, err=str(e)[:120])

        def fn(raw):
            raw.setdefault("ops", []).append(new_raw)
        _mutate_config(state, fn)
        state.audit.append({"event": "op_added", "op": name, "device": base})
        return _back(m="cmd", dev=base, msg="操作已登记（默认启用）")

    @router.post("/ui/ops/del")
    async def ops_del(request: Request, name: str = Form(""), csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad

        def fn(raw):
            raw["ops"] = [o for o in raw.get("ops", []) if o.get("name") != name]
        _mutate_config(state, fn)
        state.audit.append({"event": "op_deleted", "op": name})
        return _back()

    @router.post("/ui/ops/clear_builtin")
    async def ops_clear_builtin(request: Request, device: str = Form(""), csrf: str = Form("")):
        """清除某设备的全部模板预置操作（自定义 _custom_ 与自由命令 _raw_exec 保留）。
        v3.1 起模板不再预置操作，此按钮用于清掉历史存量。"""
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        if state.cfg.device(device) is None:
            return _back(err="未知设备")

        def fn(raw):
            raw["ops"] = [o for o in raw.get("ops", [])
                          if o.get("device") != device
                          or "_custom_" in o.get("name", "") or o.get("raw")]
        removed = sum(1 for o in state.cfg.ops
                      if o.get("device") == device
                      and "_custom_" not in o.get("name", "") and not o.get("raw"))
        try:
            _mutate_config(state, fn)
        except Exception as e:
            return _back(m="cmd", dev=device, err=str(e)[:120])
        state.audit.append({"event": "ops_cleared_builtin", "device": device,
                            "removed": removed})
        return _back(m="cmd", dev=device,
                     msg=f"已清除 {removed} 条预置操作（自定义操作保留）")

    # ---------- AI 助手 ----------
    @router.post("/ui/assistants")
    async def assistants_create(request: Request, name: str = Form(""),
                                devices: str = Form("*"), csrf: str = Form(""),
                                do: str = Form("create")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        if do == "del":
            return await _assistant_del(state, name)
        if do == "toggle":
            return await _assistant_toggle(state, name)
        if do == "reset":
            return await _assistant_reset(request, state, sid, name)
        # create 走下方独立分支
        name = name.strip()
        if not name or not all(ch.isalnum() or ch in "-_" for ch in name):
            return _back(err="助手名称只能含字母数字-_")
        token = new_token(24)
        rec = {"name": name, "token_sha256": sha256_hex(token),
               "devices": [d.strip() for d in devices.split(",") if d.strip()] or ["*"],
               "allowed_ops": ["*"], "enabled": True}

        def fn(raw):
            raw.setdefault("clients", [])
            raw["clients"] = [c for c in raw["clients"] if c.get("name") != name]
            raw["clients"].append(rec)
        _mutate_config(state, fn)
        state.audit.append({"event": "client_created", "client": name})
        host = _host_port(state, request)
        info = {"name": name, "token": token, "scope": rec["devices"],
                "mcp": _mcp_cfg(host, token),
                "handoff": _handoff_text(state, name, token, rec["devices"],
                                         request=request)}
        return await _render_assistant_page(request, state, sid, token_info=info)

    async def _assistant_toggle(state, name: str):
        def fn(raw):
            for c in raw.get("clients", []):
                if c.get("name") == name:
                    c["enabled"] = not c.get("enabled", False)
        _mutate_config(state, fn)
        state.sessions.close_for_client(name)
        state.audit.append({"event": "client_toggled", "client": name})
        return _back(base="/ui/assistants")

    async def _assistant_del(state, name: str):
        def fn(raw):
            raw["clients"] = [c for c in raw.get("clients", [])
                              if c.get("name") != name]
        _mutate_config(state, fn)
        state.sessions.close_for_client(name)
        state.audit.append({"event": "client_deleted", "client": name})
        return _back(msg=f"助手「{name}」已删除")

    async def _assistant_reset(request, state, sid, name: str):
        client = state.clients.get(name)
        if client is None:
            return _back(base="/ui/assistants", err="未知助手")
        token = new_token(24)

        def fn(raw):
            for c in raw.get("clients", []):
                if c.get("name") == name:
                    c["token_sha256"] = sha256_hex(token)
        _mutate_config(state, fn)
        state.sessions.close_for_client(name)
        state.audit.append({"event": "client_token_reset", "client": name})
        scope = client.get("devices", ["*"])
        host = _host_port(state, request)
        info = {"name": name, "token": token, "scope": scope, "reset": True,
                "mcp": _mcp_cfg(host, token),
                "handoff": _handoff_text(state, name, token, scope, request=request)}
        return await _render_assistant_page(request, state, sid, token_info=info)

    async def _render_assistant_page(request, state, sid, *,
                                     token_info=None):
        quotas = int(state.cfg.quotas.get("sessions_per_day", 20))
        clients = [{**c, "used": state.sessions.quota_used_today(c["name"]),
                    "limit": quotas} for c in state.clients.all()]
        return _render(request, "agents.html", sid,
                       clients=clients,
                       devices=_device_rows(state),
                       host=_host_port(state, request),
                       token_info=token_info)

    @router.get("/ui/assistants/handoff")
    async def assistants_handoff(request: Request, name: str = ""):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        client = state.clients.get(name)
        if client is None:
            return _back(err="未知助手")
        scope = client.get("devices", ["*"])
        placeholder = "sk-…（通行证只在创建时显示一次；请把占位符替换为你保存的完整 Token）"
        host = _host_port(state, request)
        info = {"name": name, "token": placeholder, "scope": scope,
                "view_only": True,
                "mcp": _mcp_cfg(host, placeholder),
                "handoff": _handoff_text(state, name, placeholder, scope,
                                         request=request)}
        return await _render_assistant_page(request, state, sid, token_info=info)

    # ---------- 操作记录 ----------
    @router.get("/ui/logs", response_class=HTMLResponse)
    async def logs_page(request: Request, client: str = "", risk: str = "",
                        kw: str = "", cat: str = "", limit: int = 300):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        lines = state.audit.tail(max(1, min(limit, 1000)))
        if cat == "agent":
            lines = [l for l in lines if l.get("event") in AGENT_EVENTS]
        elif cat == "sys":
            lines = [l for l in lines if l.get("event") not in AGENT_EVENTS]
        if client:
            lines = [l for l in lines if l.get("client") == client]
        if risk:
            lines = [l for l in lines if l.get("risk") == risk]
        if kw:
            kw_l = kw.lower()
            lines = [l for l in lines if kw_l in json.dumps(
                {k: l.get(k) for k in ("op", "client", "device")}, ensure_ascii=False).lower()]
        human = [_human_event(state, l) for l in lines]
        return _render(request, "logs.html", sid, lines=human[::-1],
                       filter_client=client, filter_risk=risk, filter_kw=kw, filter_cat=cat,
                       clients=state.clients.all(),
                       devices=[d.name for d in state.cfg.devices.values()],
                       exec_count=sum(1 for l in lines if l.get("event") == "exec"),
                       denied_count=sum(1 for l in lines
                                        if l.get("event") == "exec_denied"))

    # ---------- 审计一键清理（保留最近 N 天） ----------
    @router.post("/ui/audit/prune")
    async def audit_prune(request: Request, keep_days: int = Form(0), csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        if keep_days not in (1, 3, 7):
            return _back(base="/ui/logs", err="保留期只能是 1 / 3 / 7 天")
        removed = state.audit.prune_days(keep_days)
        state.audit.append({"event": "audit_pruned", "kept_days": keep_days,
                            "removed": removed})
        return _back(base="/ui/logs",
                     msg=f"已清理 {removed} 条 {keep_days} 天前的日志")

    # ---------- 系统维护（并入设备页） ----------
    @router.post("/ui/export")
    async def export_do(request: Request, passphrase: str = Form(""),
                        confirm: str = Form(""), csrf: str = Form(""),
                        inc_cfg: str = Form(""), inc_audit: str = Form(""),
                        inc_pub: str = Form(""), inc_keys: str = Form("")):
        """分项备份：配置 / 审计 / 公钥区 / 私钥区（勾选私钥区强制口令加密）。"""
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        want = {"cfg": bool(inc_cfg), "audit": bool(inc_audit),
                "pub": bool(inc_pub), "keys": bool(inc_keys)}
        if not any(want.values()):
            return _back(base="/ui/maintenance", err="请至少勾选一项备份内容")
        if want["keys"]:
            if len(passphrase) < 8:
                return _back(base="/ui/maintenance",
                             err="含私钥的备份必须设置口令（至少 8 位）")
            if passphrase != confirm:
                return _back(base="/ui/maintenance", err="两次口令不一致")
        import tarfile, tempfile, glob as _glob
        with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as tf:
            tmp_tar = tf.name
        with tarfile.open(tmp_tar, "w:gz") as t:
            if want["cfg"]:
                c = state.data / "config.json"
                if c.exists():
                    t.add(c, arcname="data/config.json")
                tdir = state.data / "templates"
                if tdir.exists():
                    t.add(tdir, arcname="data/templates")
            if want["audit"]:
                for f in sorted(state.data.glob("audit-*.jsonl")):
                    t.add(f, arcname="data/" + f.name)
            if want["pub"] and pub_dir().exists():
                t.add(pub_dir(), arcname="pub")
            if want["keys"] and _secrets_dir().exists():
                # 私钥区解包进备份（v3.2：区内文件可能已密文落盘——备份里必须是明文，
                # 由备份自身的口令加密统一保护；否则换口令恢复时解不开）
                import io as _io
                base = _secrets_dir()
                for f in sorted(base.rglob("*")):
                    if not f.is_file():
                        continue
                    data = read_secret(f)
                    ti = tarfile.TarInfo(name="keys/" + str(f.relative_to(base)))
                    ti.size = len(data)
                    ti.mode = 0o600 if is_secret_file(f) else 0o644
                    ti.mtime = int(time.time())
                    t.addfile(ti, _io.BytesIO(data))
        payload = Path(tmp_tar).read_bytes()
        os.unlink(tmp_tar)
        ts = time.strftime("%Y%m%d-%H%M%S")
        exp_dir = state.data / "exports"
        exp_dir.mkdir(exist_ok=True)
        if want["keys"]:
            from .security import encrypt_blob
            out = exp_dir / f"agentdac-backup-{ts}.enc"
            out.write_bytes(encrypt_blob(payload, passphrase))
        else:
            out = exp_dir / f"agentdac-backup-{ts}.tar.gz"
            out.write_bytes(payload)
        os.chmod(out, 0o600)
        state.audit.append({"event": "backup_exported", "file": out.name,
                            "items": ",".join(k for k, v in want.items() if v),
                            "bytes": out.stat().st_size})
        return _back(base="/ui/maintenance", msg=f"备份已生成：{out.name}")

    @router.get("/ui/export/download")
    async def export_download(request: Request, file: str = ""):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        safe = Path(file).name
        f = state.data / "exports" / safe
        if not f.exists() or f.suffix != ".enc":
            return HTMLResponse("文件不存在", status_code=404)
        return FileResponse(f, filename=safe,
                            headers={"Content-Disposition": f"attachment; filename={safe}"})

    @router.post("/ui/import")
    async def import_do(request: Request, import_file: UploadFile = None,
                        passphrase: str = Form(""), csrf: str = Form("")):
        """导入备份：.enc（口令加密）或 .tar.gz（不含私钥的明文备份）。按顶层目录恢复三区。"""
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        if import_file is None or not import_file.filename:
            return _back(base="/ui/maintenance", err="未选择文件")
        from .security import decrypt_blob, is_encrypted
        blob = await import_file.read()
        if is_encrypted(blob):
            try:
                tar_bytes = decrypt_blob(blob, passphrase)
            except Exception:
                state.audit.append({"event": "backup_import_failed",
                                    "reason": "口令错误"})
                return _back(base="/ui/maintenance", err="口令错误或文件损坏")
        else:
            tar_bytes = blob      # 明文 tar.gz（不含私钥的备份）
        import tarfile, tempfile
        tmp = tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False)
        tmp.write(tar_bytes)
        tmp.close()
        try:
            with tarfile.open(tmp.name) as t:
                members = t.getmembers()
                tops = {m.name.split("/")[0] for m in members}
                allowed = {"data", "keys", "pub"}
                if not tops & allowed:
                    return _back(base="/ui/maintenance",
                                 err="备份内容无法识别（缺少 data/keys/pub 顶层目录）")
                targets = {"data": state.data, "keys": _secrets_dir(),
                           "pub": pub_dir()}
                for top in (tops & allowed):
                    targets[top].mkdir(parents=True, exist_ok=True)
                    os.chmod(targets[top], 0o700 if top == "keys" else 0o755)
                for m in members:
                    top = m.name.split("/")[0]
                    if top not in allowed:
                        continue
                    rel = m.name[len(top) + 1:]
                    if not rel:
                        continue
                    m.name = rel
                    t.extract(m, targets[top], filter="data")
        except Exception as e:
            return _back(base="/ui/maintenance", err=f"恢复失败: {str(e)[:120]}")
        finally:
            os.unlink(tmp.name)
        for d in (_secrets_dir(), pub_dir()):
            for f in d.rglob("*"):
                try:
                    os.chmod(f, 0o600 if f.is_file() else 0o700)
                except OSError:
                    pass
        # 恢复后按当前口令状态收敛私钥区（设了口令→重新密文化；错口令密文→报错）
        try:
            ensure_zone_crypto(_secrets_dir())
        except SecretsCryptoError as e:
            state.audit.append({"event": "backup_import_failed",
                                "reason": str(e)[:150]})
            return _back(base="/ui/maintenance", err=f"私钥区加密收敛失败: {str(e)[:150]}")
        state.load()
        state.audit.append({"event": "backup_imported"})
        return _back(base="/ui/maintenance", msg="备份导入完成，配置已恢复")

    @router.post("/ui/factory_reset")
    async def factory_reset(request: Request, csrf: str = Form("")):
        sid, redirect = _guard_page(request)
        if redirect:
            return redirect
        state = request.app.state.broker
        bad = _guard_post(request, {"csrf": csrf}, sid)
        if bad:
            return bad
        ts = time.strftime("%Y%m%d-%H%M%S")
        bak = state.data / f"backup-{ts}"
        bak.mkdir(parents=True, exist_ok=True)
        for f in ("config.json", "totp.secret", "grants.json"):
            src = state.data / f
            if src.exists():
                os.replace(src, bak / f)
        sk = _secrets_dir()
        for child in list(sk.iterdir()):
            shutil.move(str(child), str(bak / child.name))
        fresh = {
            "config_version": 3,
            "listen": f"{state.cfg.listen_host}:{state.cfg.listen_port}",
            "tls": state.cfg.tls,
            "totp": {"enabled": True, "window": 1, "lockout": {"fails": 5, "seconds": 600}},
            "quotas": {"sessions_per_day": 20},
            "default_ttl_minutes": 15,
            "self_protect": {"data_host_path": state.cfg.self_protect.get(
                "data_host_path", "/opt/agentdac-data"),
                "container_name": state.cfg.self_protect.get("container_name", "agentdac")},
            "clients": [], "ops": [], "devices": [],
        }
        (state.data / "config.json").write_text(
            json.dumps(fresh, ensure_ascii=False, indent=2), encoding="utf-8")
        os.chmod(state.data / "config.json", 0o600)
        state.load()
        state.audit.append({"event": "factory_reset", "backup": str(bak)})
        return RedirectResponse("/ui/setup", status_code=303)

    # ---------- 审计人话化 ----------
    def _human_event(state, l: dict) -> dict:
        out = dict(l)
        if l.get("event") == "exec":
            op = state.catalog.get(l.get("op", ""))
            out["op_label"] = op.label if op else l.get("op", "?")
            out["human"] = f"执行了「{out['op_label']}」"
            out["expires_iso"] = None
        elif l.get("event") == "session_open":
            out["expires_iso"] = session_iso(l.get("expires"))
        return out

    return router
