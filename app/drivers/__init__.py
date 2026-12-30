"""驱动注册表与工厂。

v2 执行通道：ssh-exec / local-ssh（broker 自持常态密钥，仅 exec 白名单命令）
v1 逃逸舱：cert / key-inject / temp-account（凭证签发，设备须 allow_full_grant 才可用）
"""
from __future__ import annotations

from .base import (DriverError, GrantCredential, generate_ed25519_keypair,
                   grant_id, key_fingerprint)
from .cert import CertDriver
from .key_inject import KeyInjectDriver
from .temp_account import TempAccountDriver
from .ssh_exec import SshExecDriver

DRIVER_CLASSES: dict[str, type] = {
    "cert": CertDriver,
    "key-inject": KeyInjectDriver,
    "temp-account": TempAccountDriver,
    "ssh-exec": SshExecDriver,
    "local-ssh": SshExecDriver,
}

FULL_GRANT_DRIVERS = {"cert", "key-inject", "temp-account"}


def create_driver(device) -> object:
    cls = DRIVER_CLASSES.get(device.driver)
    if cls is None:
        raise DriverError(f"未注册的驱动: {device.driver!r}")
    return cls(device, device.params)


def create_exec_driver(device) -> SshExecDriver:
    cls = DRIVER_CLASSES.get(device.driver)
    if cls is None or not hasattr(cls, "exec"):
        raise DriverError(f"设备 {device.name} 的驱动不支持 exec: {device.driver!r}")
    return cls(device, device.params)


__all__ = [
    "DRIVER_CLASSES", "FULL_GRANT_DRIVERS", "create_driver", "create_exec_driver",
    "DriverError", "GrantCredential", "generate_ed25519_keypair", "grant_id",
    "key_fingerprint", "CertDriver", "KeyInjectDriver", "TempAccountDriver",
    "SshExecDriver",
]
