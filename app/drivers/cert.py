"""CertDriver：标准 OpenSSH 证书通道（Unraid 等）。

- 设备侧一次性配置：TrustedUserCAKeys 指向 broker CA 公钥（部署期完成）
- grant：CA 签发短时效证书 + 一次性临时私钥 → 返回 agent
- revoke：无需动作（证书过期后新登录即失效）——已知协议层限制，见详细设计 §12
"""
from __future__ import annotations

import datetime as _dt
import tempfile
from pathlib import Path

from ..secrets_io import with_plaintext
from .base import GrantCredential, _run, generate_ed25519_keypair, grant_id, key_fingerprint


class CertDriver:
    def __init__(self, device, params: dict):
        self._device = device
        self._ca_key = params["ca_key"]
        self._principals: list[str] = params["principals"]

    def grant(self, device, ttl_minutes: int) -> GrantCredential:
        gid = grant_id(device.name)
        expires = (_dt.datetime.now(_dt.timezone.utc)
                   + _dt.timedelta(minutes=ttl_minutes)).isoformat(timespec="seconds")
        with tempfile.TemporaryDirectory(prefix="agentdac-") as td:
            keypath = Path(td) / "key"
            _run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(keypath),
                  "-C", f"broker-grant-{gid}"])
            # CA 私钥经临时明文副本签名（配合 /keys 落盘加密；副本用毕即删）
            with with_plaintext(self._ca_key) as ca_plain:
                _run(["ssh-keygen", "-s", str(ca_plain),
                      "-I", f"broker-grant-{gid}",
                      "-n", ",".join(self._principals),
                      "-V", f"+{ttl_minutes}m",
                      str(keypath) + ".pub"])
            priv = keypath.read_text(encoding="utf-8")
            cert = (keypath.with_name(keypath.name + "-cert.pub")).read_text(encoding="utf-8").strip()
            pub_line = (keypath.with_suffix(".pub")).read_text(encoding="utf-8").strip()
            fp = key_fingerprint(pub_line)
        return GrantCredential(
            type="cert", grant_id=gid, device=device.name, expires=expires,
            private_key=priv, certificate=cert, key_fp=fp,
        )

    def revoke(self, device, grant_record: dict) -> None:
        return None  # 证书过期即死，设备零残留

    def sweep(self, device, active_keys: set[str]) -> list[str]:
        return []
