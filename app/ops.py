"""clients 注册表 + op 目录：校验、渲染、自保护拒绝清单。配置为唯一真源。

v3：新增 raw 自由命令 op（黑名单/不限模式专用）：
- raw=True 的 op（template="{cmd}"）绕过 shell 元字符全局拒绝——
  自由命令本身就是要执行的命令，元字符校验无意义；
  仍受：黑名单拦截（exec 层，按设备模式）、自保护清单、超时/输出限制
- 白名单模式下 raw op 被 exec 层直接拒绝（raw_exec_disabled）
"""
from __future__ import annotations

import fnmatch
import re


class ClientDisabled(Exception):
    pass


class Clients:
    """token 哈希 → client 记录解析；config 为唯一真源（内存视图）。"""

    def __init__(self, records: list[dict]):
        self._by_name: dict[str, dict] = {}
        for c in records:
            rec = dict(c)
            rec.setdefault("devices", ["*"])
            rec.setdefault("allowed_ops", ["*"])
            rec.setdefault("enabled", True)
            self._by_name[rec["name"]] = rec

    def all(self) -> list[dict]:
        return [dict(v) for v in self._by_name.values()]

    def get(self, name: str) -> dict | None:
        return self._by_name.get(name)

    def assert_can(self, client: dict, device: str, op_name: str) -> None:
        if not client.get("enabled", False):
            raise ClientDisabled("client_disabled")
        allowed_devices = client.get("devices", ["*"])
        if "*" not in allowed_devices and device not in allowed_devices:
            raise PermissionError(f"device_not_allowed: {device}")
        patterns = client.get("allowed_ops", ["*"])
        full = f"{device}/{op_name}"
        if not any(fnmatch.fnmatch(full, p) or fnmatch.fnmatch(op_name, p)
                   for p in patterns):
            raise PermissionError(f"op_not_allowed: {op_name}")


class SelfProtectViolation(ValueError):
    pass


# 旧版产品名/路径保留为保护令牌：防历史升级用户被旧容器名/旧路径绕过自保护
SELF_PROTECT_TOKENS = ("dsh-broker", "/mnt/user/appdata/dsh-broker",
                       "agentdoorman", "agentdac")
GLOBAL_PARAM_DENY = re.compile(r"[;&|`$<>\r\n'\"\\{}]")
RAW_OP_NAME_SUFFIX = "_raw_exec"


class Op:
    def __init__(self, raw: dict):
        self.name = raw["name"]
        self.device = raw["device"]
        self.template = raw["template"]
        self.risk = raw.get("risk", "read")
        self.sensitive = bool(raw.get("sensitive", False))
        self.label = raw.get("label") or raw["name"]      # 人话名
        self.desc = raw.get("desc", "")                    # 人话说明
        self.enabled = bool(raw.get("enabled", True))      # AI 能否使用此项
        self.raw = bool(raw.get("raw", False))             # 自由命令 op
        self.params: dict[str, str] = dict(raw.get("params", {}))
        if self.risk not in ("read", "write"):
            raise ValueError(f"op {self.name}: risk 必须是 read/write")
        if not self.template:
            raise ValueError(f"op {self.name}: 缺少 template")
        if self.raw and "{cmd}" not in self.template:
            raise ValueError(f"op {self.name}: raw op 模板必须含 {{cmd}}")
        for pname, pattern in self.params.items():
            try:
                re.compile(pattern)
            except re.error as e:
                raise ValueError(f"op {self.name} 参数 {pname} 正则非法: {e}")

    def human_params(self) -> str:
        """给 AI 看的参数说明。"""
        if not self.params:
            return "无参数"
        return "; ".join(f"{k}（须匹配 {v or '任意'}）" if v else k
                         for k, v in self.params.items())


def raw_op_name(device: str) -> str:
    return f"{device}{RAW_OP_NAME_SUFFIX}"


def make_raw_op(device: str) -> dict:
    """黑名单/不限模式的自由命令 op 定义。"""
    return {"name": raw_op_name(device), "device": device,
            "template": "{cmd}", "raw": True, "risk": "write",
            "label": "自由命令", "desc": "执行任意命令（受黑名单与保护规则约束）",
            "enabled": True, "params": {"cmd": ""}}


class OpCatalog:
    def __init__(self, ops: list[dict], data_host_path: str = "/opt/agentdac-data",
                 container_name: str = "agentdac", extra_tokens: list[str] | None = None):
        self._ops: dict[str, Op] = {}
        self.data_host_path = data_host_path
        self.container_name = container_name
        self.extra_tokens = [t for t in (extra_tokens or []) if t]
        for o in ops:
            op = Op(o)
            self._self_protect(op.name, f"op name {op.name}")
            self._self_protect(op.template, f"op {op.name} template")
            for p in op.params.values():
                self._self_protect(p, f"op {op.name} param regex")
            self._ops[op.name] = op

    def _self_protect(self, text: str, what: str) -> None:
        low = text.lower()
        for token in SELF_PROTECT_TOKENS + tuple(self.extra_tokens):
            if token.lower() in low:
                raise SelfProtectViolation(
                    f"自保护拒绝：{what} 触及 broker 自身（{token}）。"
                    "broker 生命周期只能经 Unraid Web UI / 本地控制台管理。")

    def get(self, name: str) -> Op | None:
        return self._ops.get(name)

    def all(self) -> list[dict]:
        return [{"name": o.name, "device": o.device, "risk": o.risk,
                 "sensitive": o.sensitive, "params": o.params,
                 "label": o.label, "desc": o.desc, "enabled": o.enabled,
                 "raw": o.raw}
                for o in self._ops.values()]

    def by_device(self, device: str) -> list[Op]:
        return [o for o in self._ops.values() if o.device == device]

    def toggle(self, name: str) -> bool | None:
        """翻转 op 启用状态（UI 权限勾选）。返回新状态；未知 op 返回 None。"""
        op = self._ops.get(name)
        if op is None:
            return None
        op.enabled = not op.enabled
        return op.enabled

    def validate_and_render(self, op: Op, params: dict) -> str:
        given = set(params.keys())
        expected = set(op.params.keys())
        if given != expected:
            extra = sorted(given - expected)
            miss = sorted(expected - given)
            raise ValueError(f"参数不匹配: 多余={extra} 缺失={miss}")
        for pname, value in params.items():
            if not isinstance(value, str):
                raise ValueError(f"参数 {pname} 必须是字符串")
            # raw 自由命令：cmd 参数不做元字符/正则校验（黑名单在 exec 层拦截）
            if op.raw and pname == "cmd":
                if not value.strip():
                    raise ValueError("参数 cmd 不能为空")
                continue
            if GLOBAL_PARAM_DENY.search(value):
                raise ValueError(f"参数 {pname} 含被禁字符（shell 元字符）")
            pattern = op.params.get(pname, "")
            if pattern and not re.fullmatch(pattern, value):
                raise ValueError(f"参数 {pname} 不匹配白名单")
        command = op.template.format(**params)
        self._self_protect(command, "渲染后的命令")
        return command

    def check_blacklist(self, command: str, rules: tuple[str, ...]) -> str | None:
        """返回命中的黑名单规则；未命中返回 None。"""
        low = command.lower()
        for r in rules:
            token = r.strip().lower()
            if token and token in low:
                return r.strip()
        return None
