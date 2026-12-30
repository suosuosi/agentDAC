"""公钥引导安装：用一次性密码登录设备写入 broker 公钥。

安全边界：
- 密码只在本次调用的内存中使用，不落盘、不写审计、返回前即弃
- 首次接触即 TOFU：返回设备主机指纹，调用方应存入设备参数，后续连接校验
- 写入方式按设备家族：
  linux/unraid → ~/.ssh/authorized_keys
  openwrt      → /etc/dropbear/authorized_keys
  mikrotik     → 不支持自动安装（RouterOS 需经 API 导入，走手动指引）
"""
from __future__ import annotations

import shlex

import paramiko

from .drivers.base import DriverError


class BootstrapError(Exception):
    pass


def _install_command(pubkey_line: str, family: str) -> str:
    q = shlex.quote(pubkey_line.strip())
    if family == "openwrt":
        target = "/etc/dropbear/authorized_keys"
        return (f"mkdir -p /etc/dropbear && touch {target} && "
                f"chmod 600 {target} && "
                f"grep -qxF {q} {target} || echo {q} >> {target}")
    # linux / unraid / custom
    return ("mkdir -p ~/.ssh && chmod 700 ~/.ssh && "
            "touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && "
            f"grep -qxF {q} ~/.ssh/authorized_keys || echo {q} >> ~/.ssh/authorized_keys")


def _run(client: paramiko.SSHClient, command: str, timeout: int = 10) -> tuple[int, str]:
    _, out, err = client.exec_command(command, timeout=timeout)
    rc = out.channel.recv_exit_status()
    text = out.read(4096).decode("utf-8", "replace")
    if rc != 0:
        detail = (err.read(2048).decode("utf-8", "replace") or text)[:300]
        raise BootstrapError(f"设备执行失败(rc={rc}): {detail}")
    return rc, text


def install_pubkey(host: str, port: int, user: str, password: str,
                   pubkey_line: str, family: str,
                   broker_key_path: str) -> dict:
    """一次性密码登录 → 写公钥 → 用新密钥重连验证。返回 {host_key_fp}。"""
    if family == "mikrotik":
        raise BootstrapError(
            "MikroTik 不支持密码自动安装：请按手动指引在 WinBox 中导入公钥")

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(host, port=port, username=user, password=password,
                       timeout=10, allow_agent=False, look_for_keys=False)
    except paramiko.AuthenticationException as e:
        raise BootstrapError("密码认证失败（检查一次性密码/SSH 用户）") from e
    except Exception as e:
        raise BootstrapError(f"连接失败: {str(e)[:200]}") from e
    try:
        server_key = client.get_transport().get_remote_server_key()
        fp = ":".join(f"{b:02x}" for b in server_key.get_fingerprint())
        _run(client, _install_command(pubkey_line, family))
    finally:
        client.close()

    # 用新密钥重连验证
    verify = paramiko.SSHClient()
    verify.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        verify.connect(host, port=port, username=user,
                       key_filename=broker_key_path,
                       timeout=10, allow_agent=False, look_for_keys=False)
        rc, text = _run(verify, "echo __adrm_ok__")
        if rc != 0 or "__adrm_ok__" not in text:
            raise BootstrapError("公钥已写入但密钥登录验证未通过")
    except BootstrapError:
        raise
    except Exception as e:
        raise BootstrapError(f"公钥已写入，但密钥登录验证失败: {str(e)[:200]}") from e
    finally:
        verify.close()
    return {"host_key_fp": fp}


def family_of(template: str) -> str:
    return {"openwrt": "openwrt", "mikrotik": "mikrotik"}.get(template, "linux")


def install_hint(template: str, device_name: str) -> str:
    """每种模板的手动安装指引。"""
    return {
        "linux": f"登录 {device_name} 后粘贴：echo '公钥内容' >> ~/.ssh/authorized_keys",
        "mikrotik": f"用 WinBox 登录 {device_name} → System → Users → 选中 broker 用户 → SSH Keys → 导入公钥文件",
        "openwrt": f"打开 {device_name} 的网页管理（LuCI）→ 系统 → 终端，粘贴：echo '公钥内容' >> /etc/dropbear/authorized_keys",
        "unraid": f"打开 {device_name} 网页管理 → 终端，粘贴：echo '公钥内容' >> /boot/config/ssh/root/authorized_keys",
        "custom": f"把公钥追加到 {device_name} 的 SSH 授权文件（~/.ssh/authorized_keys 或设备等价物）",
    }[template]
