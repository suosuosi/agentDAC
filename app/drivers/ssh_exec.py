"""SshExec 驱动：broker 以自持常态密钥 SSH 到设备执行白名单命令（v2 op 通道）。

v3：首次接触（引导安装）时钉扎的主机指纹存于 params.host_key_fp，
此后每次连接强制校验，指纹变更 → 拒绝连接（防中间人）。
"""
from __future__ import annotations

import binascii

import paramiko

from .base import DriverError


class _PinnedPolicy(paramiko.MissingHostKeyPolicy):
    """校验已钉扎指纹；未钉扎则记录（TOFU 由引导安装负责）。"""

    def __init__(self, pinned_fp: str | None):
        self._pinned = (pinned_fp or "").lower().replace(":", "")
        self.seen_fp: str | None = None

    def missing_host_key(self, client, hostname, key):
        fp = binascii.hexlify(key.get_fingerprint()).decode()
        self.seen_fp = fp
        if self._pinned and fp != self._pinned:
            pretty = ":".join(fp[i:i + 2] for i in range(0, len(fp), 2))
            raise DriverError(
                f"主机指纹变更！期望 {self._pinned}，实际 {pretty}。"
                "可能存在中间人攻击或设备重装；确认后请在设备设置中重新安装公钥。")
        # 未钉扎：接受（引导安装后会钉扎）；已注册 known_hosts 不在此路径


class SshExecDriver:
    """broker → 设备的执行通道。只提供 exec；不做任何密钥签发/注入。"""

    def __init__(self, device, params: dict):
        self._device = device
        self._broker_key = params["broker_key"]
        self._pinned_fp = params.get("host_key_fp")

    def _client(self) -> paramiko.SSHClient:
        # 私钥经内存加载（配合 /keys 落盘加密，不经临时文件）
        from ..secrets_io import read_secret_text
        from .base import load_pkey
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(_PinnedPolicy(self._pinned_fp))
        c.connect(self._device.host, port=self._device.port,
                  username=self._device.user,
                  pkey=load_pkey(read_secret_text(self._broker_key)),
                  timeout=10, allow_agent=False, look_for_keys=False)
        return c

    def exec(self, command: str, timeout: int = 10,
             max_bytes: int = 256 * 1024) -> dict:
        client = self._client()
        try:
            _, out, err = client.exec_command(command, timeout=timeout)
            rc = out.channel.recv_exit_status()
            output = out.read(max_bytes + 1).decode("utf-8", "replace")
            if len(output) > max_bytes:
                output = output[:max_bytes] + "\n...[输出截断]"
            e = err.read(4096).decode("utf-8", "replace")
        finally:
            client.close()
        return {"rc": rc, "output": output, "stderr_tail": e[:2000]}
