"""驱动基类与 SSH 公私钥工具（ssh-keygen 子进程，openssh-client 提供）。"""
from __future__ import annotations

import subprocess
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path


class DriverError(Exception):
    pass


@dataclass
class GrantCredential:
    """一次授权产出给 agent 的凭据。type ∈ cert|key|toggle"""
    type: str
    grant_id: str
    device: str
    expires: str                      # ISO8601（含时区）
    private_key: str | None = None    # OpenSSH 私钥文本（一次性）
    certificate: str | None = None    # SSH 证书文本（cert 驱动）
    user: str | None = None           # key/temp-account 登录用户名
    pubkey_line: str | None = None    # 设备侧已写入的完整公钥行（revoke 精确匹配用）
    temp_user: str | None = None      # temp-account 临时账号名
    key_fp: str | None = None         # 一次性公钥指纹


def _run(cmd: list[str]) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise DriverError(f"{cmd[0]} 失败 rc={proc.returncode}: {proc.stderr.strip()[:300]}")
    return proc.stdout


def generate_ed25519_keypair(comment: str) -> tuple[str, str, str]:
    """生成一次性 ed25519 密钥对。返回 (私钥文本, 完整公钥行[含注释], 指纹)。"""
    with tempfile.TemporaryDirectory(prefix="agentdac-") as td:
        keypath = Path(td) / "key"
        _run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(keypath),
              "-C", comment])
        priv = keypath.read_text(encoding="utf-8")
        pub_line = (keypath.with_suffix(".pub")).read_text(encoding="utf-8").strip()
        fp_out = _run(["ssh-keygen", "-lf", str(keypath.with_suffix(".pub"))])
        fp = fp_out.split()[1] if len(fp_out.split()) > 1 else fp_out.strip()
    return priv, pub_line, fp


def key_fingerprint(pub_line: str) -> str:
    parts = pub_line.split()
    if len(parts) < 2:
        raise DriverError("公钥行格式非法")
    with tempfile.TemporaryDirectory(prefix="agentdac-") as td:
        pub = Path(td) / "k.pub"
        pub.write_text(f"{parts[0]} {parts[1]}\n", encoding="utf-8")
        out = _run(["ssh-keygen", "-lf", str(pub)])
    return out.split()[1] if out.split() else out.strip()


def load_pkey(pem: str | bytes):
    """PEM 私钥文本 → paramiko PKey（内存加载，配合 /keys 落盘加密：
    不经临时文件。ed25519 / rsa / ecdsa 自动识别）。"""
    import io as _io
    import paramiko
    text = pem if isinstance(pem, str) else pem.decode("utf-8", "replace")
    last = None
    for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return cls.from_private_key(_io.StringIO(text))
        except paramiko.SSHException as e:
            last = e
    raise DriverError(f"无法解析 broker 私钥: {last}")


def grant_id(device_name: str) -> str:
    return f"{device_name}-{uuid.uuid4().hex[:8]}"
