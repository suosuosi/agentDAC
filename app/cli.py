"""agentdac 管理 CLI（仅本地执行）：init / enroll-totp / sweep。

TOTP 种子的任何写操作只允许在 broker 所在主机本地执行——不提供网络端点。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets as _pysecrets
from pathlib import Path

import pyotp

from .drivers import generate_ed25519_keypair


def _data_dir() -> Path:
    data = Path(os.environ.get("BROKER_DATA", "/data"))
    data.mkdir(parents=True, exist_ok=True)
    os.chmod(data, 0o700)
    return data


def _gen_key(path: Path, comment: str) -> None:
    """生成密钥经临时目录：私钥经 write_secret 落盘（配合私钥区落盘加密）。"""
    from .secrets_io import write_secret
    import subprocess
    import tempfile
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    with tempfile.TemporaryDirectory(prefix="agentdac-gen-") as td:
        tmpk = Path(td) / "k"
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(tmpk),
                        "-C", comment], check=True, capture_output=True)
        write_secret(path, tmpk.read_bytes())
        Path(str(path) + ".pub").write_bytes(tmpk.with_suffix(".pub").read_bytes())


def cmd_init(a: argparse.Namespace) -> None:
    data = _data_dir()
    cfg_path = data / "config.json"
    if cfg_path.exists():
        print(f"[跳过] 配置已存在: {cfg_path}")
    else:
        token = _pysecrets.token_urlsafe(24)
        token_sha = hashlib.sha256(token.encode()).hexdigest()
        config = {
            "listen": "0.0.0.0:8929",
            "totp": {"enabled": True, "window": 1,
                     "lockout": {"fails": 5, "seconds": 600}},
            "quotas": {"sessions_per_day": 20},
            "default_ttl_minutes": 15,
            "clients": [{"name": "default", "token_sha256": token_sha,
                         "max_session_ttl": {"read": 60, "write": 15},
                         "devices": ["*"], "allowed_ops": ["*"], "enabled": True}],
            "ops": [],
            "devices": [
                {"name": "unraid", "host": "192.168.1.10", "port": 22,
                 "user": "root", "driver": "local-ssh", "ttl_minutes": 15,
                 "params": {"broker_key": "/data/devices/unraid/broker_key"}},
                {"name": "immortalwrt", "host": "192.168.1.20", "port": 22,
                 "user": "root", "driver": "ssh-exec", "ttl_minutes": 15,
                 "escape_driver": "key-inject",
                 "params": {"broker_key": "/data/devices/immortalwrt/broker_key",
                            "auth_keys_path": "/etc/dropbear/authorized_keys"}},
                {"name": "routeros", "host": "192.168.1.1", "port": 22,
                 "user": "broker", "driver": "ssh-exec", "ttl_minutes": 15,
                 "escape_driver": "temp-account",
                 "params": {"broker_key": "/data/devices/routeros/broker_key",
                            "temp_user_prefix": "tmp-broker-",
                            "temp_group": "broker-limited",
                            "temp_user_address": "192.168.1.0/24"}},
            ],
        }
        cfg_path.write_text(json.dumps(config, ensure_ascii=False, indent=2),
                            encoding="utf-8")
        os.chmod(cfg_path, 0o600)
        print("=== default client API Token（仅此一次显示，请转交 agent 存入 ~/.secrets）===")
        print(token)
        print("=== 管理面 UI：首次访问 http://<host>:8929/ui/ 设置 admin 密码 ===")
        print(f"=== 配置已写入: {cfg_path} ===")

    # CA 密钥对（cert 逃逸舱备用）
    ca_dir = data / "ca"
    if not (ca_dir / "ca_key").exists():
        _gen_key(ca_dir / "ca_key", "agentdac-ca")
        print("=== CA 公钥（若启用 Unraid 逃逸舱：写入 /boot/config/ssh/ca_user_keys.pub，"
              "并在 sshd_config 首个 Match 块之前加 TrustedUserCAKeys 行）===")
        print((ca_dir / "ca_key.pub").read_text().strip())

    # 各设备 broker 长期密钥（enroll 时人工安装到设备）
    for name in ("unraid", "immortalwrt", "routeros"):
        keyp = data / "devices" / name / "broker_key"
        if not keyp.exists():
            _gen_key(keyp, f"agentdac-{name}")
            print(f"=== {name} broker 公钥（enroll 到该设备）===")
            print((Path(str(keyp) + ".pub")).read_text().strip())


def cmd_enroll_totp(a: argparse.Namespace) -> None:
    data = _data_dir()
    secret = pyotp.random_base32()
    from .secrets_io import write_secret_text
    write_secret_text(data / "totp.secret", secret + "\n")
    uri = pyotp.TOTP(secret).provisioning_uri(
        name="agentdac", issuer_name="agentdac")
    print("=== 用 Google Authenticator/Aegis「手动输入设置密钥」添加以下内容 ===")
    print(f"类型: TOTP  算法: SHA1  位数: 6  周期: 30s")
    print(f"密钥(base32): {secret}")
    print(f"otpauth URI: {uri}")
    print("=== 二维码（ASCII，终端缩放适配后扫描）===")
    qr = pyotp and None
    import qrcode
    q = qrcode.QRCode(border=1)
    q.add_data(uri)
    q.print_ascii(invert=True)
    print("=== 旧种子已作废（如有）。本 CLI 即 TOTP 管理唯一入口 ===")


def cmd_sweep(a: argparse.Namespace) -> None:
    from .config import load_config
    from .drivers import create_driver
    from .store import GrantsStore
    from .audit import AuditLog
    from .recovery import sweep_devices, revoke_expired

    data = _data_dir()
    cfg = load_config(data / "config.json")
    drivers = {name: create_driver(dev) for name, dev in cfg.devices.items()}
    store = GrantsStore(data / "grants.json")
    audit = AuditLog(data)
    revoked = revoke_expired(cfg, drivers, store, audit)
    swept = sweep_devices(cfg, drivers, store, audit)
    print(f"过期回收: {revoked or '无'}")
    print(f"残留清理: { {k: v for k, v in swept.items() if v} or '无' }")


def main() -> None:
    p = argparse.ArgumentParser(prog="broker",
                                description="agentdac 管理 CLI（仅本地）")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="初始化配置/CA/broker 密钥（已存在则跳过）")
    sub.add_parser("enroll-totp", help="生成/轮换 TOTP 种子（打印二维码）")
    sub.add_parser("sweep", help="手动触发过期回收+残留清理")
    a = p.parse_args()
    {"init": cmd_init, "enroll-totp": cmd_enroll_totp, "sweep": cmd_sweep}[a.cmd](a)


if __name__ == "__main__":
    main()
