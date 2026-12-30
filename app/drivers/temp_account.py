"""TempAccountDriver：RouterOS 临时高权账号通道（v1.1 替代旧"组切换"设计）。

- enroll：经 installer 会话创建 broker 专用账号（group=full，来源限 broker 主机）+ 导入
  broker 长期公钥（scp 公钥 → /user ssh-keys import → 清理临时文件，与 vm-self 同装法）
- grant：创建一次性临时账号 `tmp-broker-<rand>`（full）+ 导入一次性公钥 → agent 凭此登录
- revoke：/user remove 临时账号；sweep：清理非活跃授权的 tmp-broker-* 账号

为什么不用"agent 组切换"（v1.0 旧设计）：
  组切换会长期修改 agent 账号权限——revoke 失败/崩溃时 agent 卡在 full；
  临时账号模型与 cert/key-inject 语义一致（一次性凭据），残留可见可扫。
"""
from __future__ import annotations

import datetime as _dt
import secrets

import paramiko

from .base import DriverError, GrantCredential, generate_ed25519_keypair, grant_id


class TempAccountDriver:
    def __init__(self, device, params: dict):
        self._device = device
        self._broker_key = params["broker_key"]
        self._prefix = params.get("temp_user_prefix", "tmp-broker-")
        self._temp_group = params.get("temp_group", "full")
        self._temp_address = params.get("temp_user_address", "")

    # --- SSH 传输 ---
    def _client(self) -> paramiko.SSHClient:
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        c.connect(self._device.host, port=self._device.port,
                  username=self._device.user,
                  key_filename=self._broker_key,
                  timeout=10, allow_agent=False, look_for_keys=False)
        return c

    @staticmethod
    def _run(client: paramiko.SSHClient, cmd: str) -> tuple[int, str]:
        _, out, err = client.exec_command(cmd, timeout=15)
        rc = out.channel.recv_exit_status()
        text = out.read().decode("utf-8", "replace")
        e = err.read().decode("utf-8", "replace")
        text = text or e
        # RouterOS 部分失败以 rc=0 + failure: 文本表达
        if "failure:" in text.lower() or "bad command" in text.lower():
            raise DriverError(f"RouterOS 命令被拒: {cmd!r} -> {text.strip()[:300]}")
        return rc, text

    @staticmethod
    def _put_file(client: paramiko.SSHClient, name: str, text: str) -> None:
        sftp = client.open_sftp()
        try:
            with sftp.open(name, "w") as f:
                f.write(text)
        finally:
            sftp.close()

    # --- 接口实现 ---
    def enroll(self, device, installer) -> None:
        installer.install_pubkey(self._broker_key + ".pub",
                                 f"/user ssh-keys import user={device.user}",
                                 device)

    def grant(self, device, ttl_minutes: int) -> GrantCredential:
        gid = grant_id(device.name)
        rand = secrets.token_hex(4)
        uname = f"{self._prefix}{rand}"
        expires = (_dt.datetime.now(_dt.timezone.utc)
                   + _dt.timedelta(minutes=ttl_minutes)).isoformat(timespec="seconds")
        priv, pub_line, fp = generate_ed25519_keypair(f"broker-grant-{rand}")
        pubfile = f"pub-{rand}.pub"
        randpwd = secrets.token_hex(8)  # 一次性密码，用后即弃（密钥登录才是通道）
        client = self._client()
        try:
            addr = f" address={self._temp_address}" if self._temp_address else ""
            self._run(client, f"/user add name={uname} group={self._temp_group}"
                              f" password={randpwd}{addr}")
            self._put_file(client, pubfile, pub_line + "\n")
            self._run(client, f"/user ssh-keys import public-key-file={pubfile} user={uname}")
            try:
                self._run(client, f"/file remove {pubfile}")
            except DriverError:
                pass  # 清理失败不致命，sweep 兜底
        except Exception:
            # 失败回滚：临时账号存在则删
            try:
                c2 = self._client()
                c2.exec_command(f"/user remove {uname}")
                c2.close()
            except Exception:
                pass
            raise
        finally:
            client.close()
        return GrantCredential(
            type="key", grant_id=gid, device=device.name, expires=expires,
            private_key=priv, user=uname, pubkey_line=pub_line,
            temp_user=uname, key_fp=fp,
        )

    def revoke(self, device, grant_record: dict) -> None:
        uname = grant_record.get("temp_user")
        if not uname:
            return
        client = self._client()
        try:
            self._run(client, f"/user remove {uname}")
        except DriverError as e:
            # 幂等：账号已不存在视为成功
            if "no such" in str(e).lower() or "does not exist" in str(e).lower():
                return
            raise
        finally:
            client.close()

    def sweep(self, device, active_users: set[str]) -> list[str]:
        client = self._client()
        removed: list[str] = []
        try:
            _, out = self._run(client, "/user print terse")
            for line in out.splitlines():
                for token in line.split():
                    if token.startswith(self._prefix) and token not in active_users:
                        try:
                            self._run(client, f"/user remove {token}")
                            removed.append(token)
                        except DriverError:
                            pass
        finally:
            client.close()
        return removed
