"""配置加载与校验（v3 规范：设备级三道门）+ 旧版自动迁移。

v3 变更：
- 设备新增 cmd_mode（off/blacklist/whitelist）、blacklist（黑名单规则）、
  time_minutes（操作窗口时长，None=不限）
- client 级 max_session_ttl 废弃（窗口时长收敛到设备级）；字段保留但不再使用
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from pathlib import Path

V2_DRIVERS = {"ssh-exec", "local-ssh"}
V1_DRIVERS = {"cert", "key-inject", "temp-account"}
ALL_DRIVERS = V2_DRIVERS | V1_DRIVERS
REQUIRED_PARAMS = {
    "cert": ("ca_key", "principals"),
    "key-inject": ("broker_key", "auth_keys_path"),
    "temp-account": ("broker_key", "temp_group", "temp_user_address"),
    "ssh-exec": ("broker_key",),
    "local-ssh": ("broker_key",),
}
CMD_MODES = ("off", "blacklist", "whitelist")
CONFIG_VERSION = 3


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Device:
    name: str
    host: str
    port: int
    user: str
    driver: str
    ttl_minutes: int
    params: dict
    enabled: bool = True
    allow_full_grant: bool = False
    escape_driver: str | None = None
    display: str = ""
    totp_required: bool = True
    cmd_mode: str = "whitelist"          # off / blacklist / whitelist
    blacklist: tuple[str, ...] = ()      # 黑名单子串规则
    time_minutes: int | None = 5         # 操作窗口时长；None=不限

    def window_ttl(self) -> int | None:
        """会话窗口时长（分钟）。"""
        return self.time_minutes


@dataclass(frozen=True)
class Config:
    listen_host: str
    listen_port: int
    totp: dict
    quotas: dict
    self_protect: dict
    tls: dict | None
    admin: dict | None
    clients: list[dict]
    ops: list[dict]
    devices: dict[str, Device]

    def device(self, name: str) -> Device | None:
        return self.devices.get(name)


def _fail(msg: str) -> None:
    raise ConfigError(msg)


def _norm_clients(raw: dict) -> list[dict]:
    """client 解析；兼容旧顶层 token_sha256（→ default client）。"""

    def _check_hash(name: str, h: str) -> None:
        if len(h) != 64 or any(ch not in "0123456789abcdef" for ch in h.lower()):
            _fail(f"client {name}: token_sha256 必须是 64 位十六进制")

    clients = raw.get("clients")
    if isinstance(clients, list) and clients:
        out = []
        for c in clients:
            rec = dict(c)
            if not rec.get("name"):
                _fail("client 缺少 name")
            _check_hash(rec["name"], rec.get("token_sha256", ""))
            rec.setdefault("devices", ["*"])
            rec.setdefault("allowed_ops", ["*"])
            rec.setdefault("enabled", True)
            rec.pop("max_session_ttl", None)  # v3：窗口时长收敛到设备级
            out.append(rec)
        return out
    legacy = raw.get("token_sha256")
    if legacy:
        _check_hash("default", legacy)
        return [{"name": "default", "token_sha256": legacy,
                 "devices": ["*"], "allowed_ops": ["*"], "enabled": True}]
    return []


def _norm_device(item: dict, default_ttl: int) -> tuple[str, dict]:
    """单设备解析 + v2→v3 字段补齐（返回 name / 规范化 dict）。"""
    name = item.get("name", "")
    if not name:
        _fail("设备缺少 name")
    driver = item.get("driver", "")
    if not driver:
        _fail(f"{name}: 缺少 driver")
    host = item.get("host", "")
    if not host:
        _fail(f"{name}: 缺少 host")
    ttl = int(item.get("ttl_minutes", default_ttl))
    if ttl <= 0:
        _fail(f"{name}: ttl_minutes 必须 > 0")
    params = item.get("params", {})
    missing = [k for k in REQUIRED_PARAMS.get(driver, ()) if not params.get(k)]
    if missing:
        _fail(f"{name}: driver={driver} 缺少参数 {missing}")

    cmd_mode = item.get("cmd_mode", "whitelist")
    if cmd_mode not in CMD_MODES:
        _fail(f"{name}: cmd_mode 必须是 {'/'.join(CMD_MODES)}")
    blacklist = tuple(str(x).strip() for x in item.get("blacklist", [])
                      if str(x).strip())
    tm = item.get("time_minutes", 5)
    if tm is not None:
        tm = int(tm)
        if not (1 <= tm <= 1440):
            _fail(f"{name}: time_minutes 须在 1-1440 或 null（不限）")

    norm = {"name": name, "display": item.get("display", "") or name,
            "host": host, "port": int(item.get("port", 22)),
            "user": item.get("user", "root"), "driver": driver,
            "ttl_minutes": ttl, "params": dict(params),
            "enabled": bool(item.get("enabled", True)),
            "allow_full_grant": bool(item.get("allow_full_grant", False)),
            "escape_driver": item.get("escape_driver") or None,
            "totp_required": bool(item.get("totp_required", True)),
            "cmd_mode": cmd_mode, "blacklist": blacklist, "time_minutes": tm}
    return name, norm


def load_config(path: str | Path) -> Config:
    p = Path(path)
    if not p.exists():
        raise ConfigError(f"配置文件不存在: {p}")
    raw = json.loads(p.read_text(encoding="utf-8"))

    listen = raw.get("listen", "0.0.0.0:8929")
    host, _, port_s = listen.rpartition(":")
    if not host or not port_s.isdigit():
        _fail(f"listen 格式非法: {listen}")

    totp = raw.get("totp", {})
    if not isinstance(totp, dict):
        _fail("totp 必须是对象")

    quotas = raw.get("quotas", {"sessions_per_day": 20})
    self_protect = raw.get("self_protect", {
        "data_host_path": "/opt/agentdac-data",
        "container_name": "agentdac",
    })
    tls = raw.get("tls") or None
    admin = raw.get("admin") or None
    if admin is not None:
        if not admin.get("password_scrypt") or not admin.get("salt"):
            _fail("admin 配置缺少 password_scrypt/salt")

    default_ttl = int(raw.get("default_ttl_minutes", 15))
    if default_ttl <= 0:
        _fail("default_ttl_minutes 必须 > 0")

    devices: dict[str, Device] = {}
    for item in raw.get("devices", []):
        name, norm = _norm_device(item, default_ttl)
        if name in devices:
            _fail(f"设备名重复: {name}")
        devices[name] = Device(**norm)

    clients = _norm_clients(raw)   # 允许空 clients（全新安装态）
    ops = raw.get("ops", [])
    if not isinstance(ops, list):
        _fail("ops 必须是列表")

    return Config(
        listen_host=host, listen_port=int(port_s),
        totp=totp, quotas=quotas, self_protect=self_protect,
        tls=tls, admin=admin, clients=clients, ops=ops, devices=devices,
    )


def verify_token_sha(config_clients: list[dict], provided: str | None) -> dict | None:
    """token → client 记录。常数时间比较每个 client 的哈希。"""
    if not provided:
        return None
    digest = hashlib.sha256(provided.encode("utf-8")).hexdigest()
    for c in config_clients:
        if hmac.compare_digest(digest, c.get("token_sha256", "").lower()):
            return c
    return None
