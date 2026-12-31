"""KeyInjectDriver：Dropbear / openssh 设备的临时公钥写入通道（ImmortalWrt 等）。

传输注意：Dropbear 默认无 SFTP 子系统 → 全部经 exec_command（cat/printf/sed，
BusyBox 兼容）。测试时可 monkeypatch _read_auth_keys/_write_auth_keys 脱离传输层。

- enroll：经 installer 会话把 broker 长期公钥追加到设备 authorized_keys（部署期一次）
- grant：生成一次性临时密钥对，追加临时公钥行（行内注释带 grant 标记）
- revoke：按整行精确删除（幂等）
- sweep：清理非活跃授权的 broker-grant 行
"""
from __future__ import annotations

import datetime as _dt

import paramiko

from .base import DriverError, GrantCredential, generate_ed25519_keypair, grant_id


class KeyInjectDriver:
    def __init__(self, device, params: dict):
        self._device = device
        self._broker_key = params["broker_key"]
        self._auth_keys_path = params["auth_keys_path"]

    # --- SSH 传输 ---
    def _client(self) -> paramiko.SSHClient:
        # 私钥经内存加载（配合 /keys 落盘加密，不经临时文件）
        from ..secrets_io import read_secret_text
        from .base import load_pkey
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        c.connect(self._device.host, port=self._device.port,
                  username=self._device.user,
                  pkey=load_pkey(read_secret_text(self._broker_key)),
                  timeout=10, allow_agent=False, look_for_keys=False)
        return c

    @staticmethod
    def _run(client: paramiko.SSHClient, cmd: str) -> str:
        _, out, err = client.exec_command(cmd, timeout=15)
        rc = out.channel.recv_exit_status()
        text = out.read().decode("utf-8", "replace")
        e = err.read().decode("utf-8", "replace")
        if rc != 0:
            raise DriverError(f"设备命令失败 rc={rc}: {cmd!r} -> {(e or text).strip()[:300]}")
        return text

    # --- 授权文件读写（exec 版，BusyBox 兼容；单测可覆写此二方法） ---
    def _read_auth_keys(self) -> str:
        c = self._client()
        try:
            return self._run(c, f"cat {self._auth_keys_path} 2>/dev/null")
        finally:
            c.close()

    def _write_auth_keys(self, lines: list[str]) -> None:
        c = self._client()
        try:
            if lines:
                quoted = " ".join("'" + x + "'" for x in lines)
                self._run(c, f"printf '%s\\n' {quoted} > {self._auth_keys_path}")
            else:
                self._run(c, f"> {self._auth_keys_path}")
        finally:
            c.close()

    # --- 接口实现 ---
    def enroll(self, device, installer) -> None:
        installer.install_pubkey(self._broker_key + ".pub", self._auth_keys_path)

    def grant(self, device, ttl_minutes: int) -> GrantCredential:
        gid = grant_id(device.name)
        expires = (_dt.datetime.now(_dt.timezone.utc)
                   + _dt.timedelta(minutes=ttl_minutes)).isoformat(timespec="seconds")
        priv, pub_line, fp = generate_ed25519_keypair(f"broker-grant-{gid}")
        existing = self._read_auth_keys()
        lines = [x.strip() for x in existing.splitlines()
                 if x.strip() and f"broker-grant-{gid}" not in x]
        lines.append(pub_line)
        self._write_auth_keys(lines)
        return GrantCredential(
            type="key", grant_id=gid, device=device.name, expires=expires,
            private_key=priv, user=device.user, pubkey_line=pub_line, key_fp=fp,
        )

    def revoke(self, device, grant_record: dict) -> None:
        line = grant_record.get("pubkey_line")
        if not line:
            return
        lines = [x.strip() for x in self._read_auth_keys().splitlines()
                 if x.strip() and x.strip() != line]
        self._write_auth_keys(lines)

    def sweep(self, device, active_lines: set[str]) -> list[str]:
        removed: list[str] = []
        keep: list[str] = []
        for x in self._read_auth_keys().splitlines():
            s = x.strip()
            if not s:
                continue
            if "broker-grant-" in s and s not in active_lines:
                removed.append(s)
                continue
            keep.append(s)
        if removed:
            self._write_auth_keys(keep)
        return removed
