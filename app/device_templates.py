"""设备类型模板：预置"能做的事"（人话名+说明+技术命令），让用户选得明白。

支持面：任何能 SSH 的设备都能接入（SSH 是统一通道）；
模板只是按设备家族预置了常用的"能做的事"，装完随时增删。
"""
from __future__ import annotations

import re

DEVICE_TEMPLATES = {
    "linux": {
        "label": "Linux 主机 · 通用 SSH",
        "icon": "🐧",
        "desc": "最通用：任何能 SSH 的 Linux（预置：状态/日志/磁盘/服务）",
        "user": "root",
        "preset": [
            {"name": "uname", "label": "系统信息", "desc": "版本与运行时间",
             "template": "uname -a && uptime", "risk": "read"},
            {"name": "df", "label": "磁盘空间", "desc": "各分区剩余空间",
             "template": "df -h", "risk": "read"},
            {"name": "mem", "label": "内存占用", "desc": "内存使用情况",
             "template": "free -h", "risk": "read"},
            {"name": "svc_status", "label": "服务状态", "desc": "某个服务的运行状态",
             "template": "systemctl status {service}", "risk": "read",
             "params": {"service": "^[A-Za-z0-9_.@-]+$"}},
            {"name": "svc_restart", "label": "重启一个服务", "desc": "重启指定系统服务",
             "template": "systemctl restart {service}", "risk": "write",
             "params": {"service": "^[A-Za-z0-9_.@-]+$"}},
        ],
    },
    "mikrotik": {
        "label": "路由器 · MikroTik",
        "icon": "🌐",
        "desc": "预置：接口/WiFi 名单/VPN 隧道/日志",
        "user": "root",
        "preset": [
            {"label": "路由器概况", "desc": "名字、版本、运行时间",
             "template": "/system identity print", "risk": "read"},
            {"label": "网络接口状态", "desc": "每个网口的名字、开关状态",
             "template": "/interface print", "risk": "read"},
            {"name": "ip_addr", "label": "IP 地址列表", "desc": "各网口的 IP 配置",
             "template": "/ip address print", "risk": "read"},
            {"name": "dhcp_leases", "label": "谁连着网络", "desc": "当前连接的所有设备名单",
             "template": "/ip dhcp-server lease print", "risk": "read"},
            {"name": "wg", "label": "VPN 隧道状态", "desc": "WireGuard 隧道列表",
             "template": "/interface wireguard print", "risk": "read"},
            {"name": "wg_peers", "label": "VPN 用户列表", "desc": "隧道上的所有用户",
             "template": "/interface wireguard peers print", "risk": "read"},
            {"name": "log", "label": "系统日志", "desc": "路由器最近发生的事",
             "template": "/log print", "risk": "read"},
            {"name": "iface_enable", "label": "打开一个网络接口", "desc": "把指定网口设为启用",
             "template": "/interface enable {name}", "risk": "write",
             "params": {"name": "^[A-Za-z0-9-]+$"}},
            {"name": "iface_disable", "label": "关闭一个网络接口", "desc": "把指定网口停用（关错会断网）",
             "template": "/interface disable {name}", "risk": "write",
             "params": {"name": "^[A-Za-z0-9-]+$"}},
        ],
    },
    "openwrt": {
        "label": "路由器 · OpenWrt 系",
        "icon": "🌐",
        "desc": "预置：配置查看/日志/VPN/磁盘",
        "user": "root",
        "preset": [
            {"label": "系统信息", "desc": "版本、内核、运行时间",
             "template": "uname -a", "risk": "read"},
            {"name": "uci_show", "label": "配置查看", "desc": "查看指定模块的设置（网络/防火墙等）",
             "template": "uci show {section}", "risk": "read",
             "params": {"section": "^[a-zA-Z0-9_.@-]+$"}},
            {"name": "wg_show", "label": "VPN 隧道状态", "desc": "WireGuard 隧道详情",
             "template": "wg show", "risk": "read"},
            {"name": "log_tail", "label": "最近日志", "desc": "系统日志最后 N 行",
             "template": "logread | tail -n {n}", "risk": "read",
             "params": {"n": "^[0-9]{1,4}$"}},
            {"name": "df", "label": "磁盘空间", "desc": "存储剩余空间",
             "template": "df -h", "risk": "read"},
            {"name": "iface_up", "label": "启用网络", "desc": "打开指定网络",
             "template": "ifup {iface}", "risk": "write",
             "params": {"iface": "^[a-zA-Z0-9_-]+$"}},
            {"name": "iface_down", "label": "停用网络", "desc": "关闭指定网络",
             "template": "ifdown {iface}", "risk": "write",
             "params": {"iface": "^[a-zA-Z0-9_-]+$"}},
        ],
    },
    "unraid": {
        "label": "NAS / 服务器 · Unraid 系",
        "icon": "💾",
        "desc": "预置：磁盘空间（宿主 Docker 操作默认拉黑——门房自身跑在 Docker 里）",
        "user": "root",
        "defaults": {"totp_required": True, "cmd_mode": "whitelist",
                      "time_minutes": 5,
                      "blacklist": ["agentdac", "agentdoorman", "dsh-broker",
                                     "docker restart agentdac", "docker rm "],
                      },
        "preset": [
            {"name": "df", "label": "磁盘空间", "desc": "存储池剩余空间",
             "template": "df -h /mnt/user", "risk": "read"},
        ],
    },

    "custom": {
        "label": "自定义 · 从零开始",
        "icon": "🧩",
        "desc": "装完钥匙后自己添加操作（适合不常见的设备）",
        "user": "root",
        "preset": [],
    },
}


def build_ops_for(device_name: str, template_key: str, data=None) -> list[dict]:
    """按模板为设备生成 ops 配置（op 名自动加设备前缀防冲突）。

    data 传入时走模板库（内置+已导入）；否则仅内置。"""
    tpl = (all_templates(data) if data is not None else DEVICE_TEMPLATES).get(template_key)
    if tpl is None:
        raise KeyError(f"未知设备模板: {template_key}")
    out = []
    for i, o in enumerate(tpl["preset"]):
        suffix = o.get("name") or f"op{i + 1}"
        entry = {
            "name": f"{device_name}_{suffix}",
            "device": device_name,
            "template": o["template"],
            "risk": o["risk"],
            "label": o["label"],
            "desc": o.get("desc", ""),
            "enabled": o["risk"] == "read",   # 默认只读启用，动手项默认关
        }
        if o.get("params"):
            entry["params"] = o["params"]
        out.append(entry)
    return out



# ═══ v3.1 模板体系：内置模板可导出，第三方模板可导入（人审后生效）═══
import json as _json
from pathlib import Path as _Path

FAMILY_MAP = {"mikrotik": "mikrotik", "openwrt": "openwrt", "unraid": "unraid"}


def tpl_to_json(key: str, tpl: dict) -> dict:
    """内置模板 → 可分享的 JSON 模板格式。"""
    return {"template_id": key, "version": 1, "builtin": True,
            "name": tpl["label"], "icon": tpl.get("icon", "🐧"),
            "desc": tpl.get("desc", ""),
            "family": FAMILY_MAP.get(key, "linux"),
            "defaults": {"totp_required": True, "cmd_mode": "whitelist",
                         "time_minutes": 5},
            "ops": [{"op": (o.get("name") or f"op{i + 1}"),
                     "label": o["label"], "desc": o.get("desc", ""),
                     "template": o["template"], "risk": o["risk"],
                     **({"params": o["params"]} if o.get("params") else {})}
                    for i, o in enumerate(tpl["preset"])]}


def _norm_imported(raw: dict, file: str) -> dict:
    """导入 JSON → 内部模板形态（与 DEVICE_TEMPLATES 同构）。"""
    return {"label": raw.get("name", raw.get("template_id", "未命名")),
            "icon": raw.get("icon", "📦"), "desc": raw.get("desc", ""),
            "user": "root", "imported": True, "file": file,
            "family": raw.get("family", "linux"),
            "preset": [{"name": o.get("op") or f"op{i + 1}",
                        "label": o.get("label", o.get("op", f"op{i + 1}")),
                        "desc": o.get("desc", ""), "template": o["template"],
                        "risk": o.get("risk", "read"),
                        **({"params": o["params"]} if o.get("params") else {})}
                       for i, o in enumerate(raw.get("ops", []))]}


def load_imported(data) -> dict:
    """扫描 /data/templates/*.json → {id: 内部模板形态}。"""
    out = {}
    d = _Path(data) / "templates"
    if d.exists():
        for f in sorted(d.glob("*.json")):
            try:
                raw = _json.loads(f.read_text(encoding="utf-8"))
                tid = str(raw.get("template_id") or f.stem)
                if tid in DEVICE_TEMPLATES:
                    continue       # 内置 id 不被导入覆盖（防替换投毒）
                out[tid] = _norm_imported(raw, f.name)
            except Exception:
                continue
    return out


def all_templates(data) -> dict:
    """内置 + 已导入（导入不覆盖内置同名）。"""
    merged = {k: dict(v, builtin=True) for k, v in DEVICE_TEMPLATES.items()}
    merged.update(load_imported(data))
    return merged


def validate_template_json(raw) -> list[str]:
    """导入校验：结构/命令/正则/风险/自保护。返回错误清单（空=通过）。"""
    errs: list[str] = []
    if not isinstance(raw, dict):
        return ["顶层必须是 JSON 对象"]
    tid = str(raw.get("template_id", ""))
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,30}", tid):
        errs.append("template_id 缺失或非法（小写字母/数字/短横线，2-31 字符）")
    if tid in DEVICE_TEMPLATES:
        errs.append("template_id 与内置模板重名——内置模板不可覆盖（请换一个 id）")
    if not raw.get("name"):
        errs.append("缺少 name（模板显示名）")
    ops = raw.get("ops")
    if not isinstance(ops, list) or not ops:
        errs.append("缺少 ops 操作清单（至少一条操作）")
    else:
        seen = set()
        for i, o in enumerate(ops):
            tag = f"ops[{i}]"
            if not o.get("op"):
                errs.append(f"{tag} 缺少 op 名")
                continue
            if o["op"] in seen:
                errs.append(f"{tag} op 名重复: {o['op']}")
            seen.add(o["op"])
            if o.get("risk") not in ("read", "write"):
                errs.append(f"{tag}({o.get('op')}) risk 必须是 read/write")
            if not o.get("template"):
                errs.append(f"{tag}({o.get('op')}) 缺少命令模板")
            for pn, pt in (o.get("params") or {}).items():
                try:
                    re.compile(pt)
                except re.error as e:
                    errs.append(f"{tag} 参数 {pn} 正则非法: {e}")
    blob = _json.dumps(raw, ensure_ascii=False).lower()
    for token in ("dsh-broker", "agentdac", "agentdoorman", "/mnt/user/appdata",
                  "/keys", "totp.secret", "admin_secret"):
        if token in blob:
            errs.append(f"自保护拒绝：模板触及程序自身（{token}）")
            break
    return errs


def templates_dir(data) -> _Path:
    return _Path(data) / "templates"
