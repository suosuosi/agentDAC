"""私钥区（/keys）落盘加密助手（v3.2）。

AGENTDAC_SECRETS_PASSPHRASE 设了 → 区内秘密文件一律 AES-256-GCM（ADRM1 信封，
复用 security.encrypt_blob）密文落盘，读取按需内存解密；未设 → 明文落盘 +
总览横幅警告（横幅由调用方按 enabled() 展示）。

约定（事故防线）：
- 区内任何秘密文件的读写必须走本模块；散装 read_text/write_text 是事故
- 非秘密标记文件（时间戳/消耗标记）不参与加密，见 NON_SECRET
- 启动时 ensure_zone_crypto：设了口令→明文区就地加密并验密；未设口令而区已密
  → fail-closed 拒启；错口令 → fail-fast（不留半个起不来的容器）
- 防护边界：防磁盘/镜像/备份被拖走后直接读出私钥与种子；防不了能读容器
  环境变量或宿主 root 的人（诚实边界，与 README 口径一致）
"""
from __future__ import annotations

import contextlib
import os
import tempfile
from pathlib import Path

from .security import decrypt_blob, encrypt_blob, is_encrypted


class SecretsCryptoError(RuntimeError):
    """私钥区加解密失败（口令缺失/不匹配/文件损坏）——fail-closed 专用。"""


# 非秘密文件：时间戳/消耗标记，不参与加密（明文落盘，进出备份均保持原样）
NON_SECRET = {".seed-consumed", "totp.confirmed"}


def passphrase() -> str | None:
    v = os.environ.get("AGENTDAC_SECRETS_PASSPHRASE", "")
    return v or None


def enabled() -> bool:
    """落盘加密是否开启（总览横幅/维护页状态用）。"""
    return passphrase() is not None


def is_secret_file(path: Path) -> bool:
    return path.name not in NON_SECRET


def read_secret(path: Path) -> bytes:
    """读区内文件 → 明文字节。密文且无口令 → fail-closed。"""
    blob = Path(path).read_bytes()
    if not is_encrypted(blob):
        return blob
    pw = passphrase()
    if pw is None:
        raise SecretsCryptoError(
            f"{path} 已加密但未设置 AGENTDAC_SECRETS_PASSPHRASE——拒绝读取（fail-closed）")
    try:
        return decrypt_blob(blob, pw)
    except Exception as e:
        raise SecretsCryptoError(
            f"{path} 解密失败：口令不匹配或文件已损坏（{type(e).__name__}）") from e


def read_secret_text(path: Path) -> str:
    return read_secret(path).decode("utf-8")


def write_secret(path: Path, data: bytes, mode: int = 0o600) -> None:
    """写区内文件：开了口令且是秘密文件 → 密文落盘；否则原样。"""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    pw = passphrase()
    out = encrypt_blob(data, pw) if (pw and is_secret_file(p)) else data
    p.write_bytes(out)
    os.chmod(p, mode)


def write_secret_text(path: Path, text: str, mode: int = 0o600) -> None:
    write_secret(path, text.encode("utf-8"), mode)


def ensure_zone_crypto(sk: Path) -> str:
    """启动迁移：按口令状态把私钥区收敛到唯一合法形态。返回 'empty'/'plaintext'/'encrypted'。

    - 未设口令 + 区内有密文 → SecretsCryptoError（fail-closed 拒启）
    - 设了口令 → 明文文件就地加密；已有密文逐一验证可解（错口令 fail-fast）
    """
    sk = Path(sk)
    if not sk.exists():
        return "empty"
    files = [f for f in sorted(sk.rglob("*"))
             if f.is_file() and is_secret_file(f)]
    if not files:
        return "empty"
    states = [("enc" if is_encrypted(f.read_bytes()) else "plain", f) for f in files]
    pw = passphrase()
    if pw is None:
        if any(s == "enc" for s, _ in states):
            raise SecretsCryptoError(
                "私钥区已加密但未设置 AGENTDAC_SECRETS_PASSPHRASE：拒绝启动（fail-closed）。"
                "补上与加密时一致的环境变量，或用备份恢复明文区。")
        return "plaintext"
    for s, f in states:
        if s == "plain":
            write_secret(f, f.read_bytes())
        else:
            read_secret(f)          # 错口令/损坏 → SecretsCryptoError，启动即失败
    return "encrypted"


@contextlib.contextmanager
def with_plaintext(path: Path):
    """给 ssh-keygen 等外部子进程一个临时明文副本。

    副本优先放 /dev/shm（tmpfs=内存，不碰磁盘），不可用则回退系统临时目录；
    0600 权限，用毕即删。明文文件直接复制，密文文件先解密。
    """
    data = read_secret(Path(path))
    base = "/dev/shm" if (os.path.isdir("/dev/shm")
                          and os.access("/dev/shm", os.W_OK)) else None
    with tempfile.NamedTemporaryFile(prefix="agentdac-pl-", dir=base,
                                     delete=False) as tf:
        tf.write(data)
    tmp = Path(tf.name)
    os.chmod(tmp, 0o600)
    try:
        yield tmp
    finally:
        with contextlib.suppress(OSError):
            tmp.unlink()


def prepare_tls_paths(tls_cfg: dict) -> dict:
    """TLS 证书/私钥 → 明文临时副本，供 uvicorn 绑定时读取；进程退出自动清理。

    返回 {"ssl_certfile": ..., "ssl_keyfile": ...}。证书不存在时交回原路径
    （由 uvicorn 报错，与原行为一致）。
    """
    import atexit
    import shutil
    base = tempfile.mkdtemp(prefix="agentdac-tls-")
    atexit.register(shutil.rmtree, base, True)
    out = {}
    for k, arg in (("cert", "ssl_certfile"), ("key", "ssl_keyfile")):
        p = Path(tls_cfg[k])
        if p.exists():
            tmp = base / p.name
            tmp.write_bytes(read_secret(p))
            os.chmod(tmp, 0o600)
            out[arg] = str(tmp)
        else:
            out[arg] = str(p)
    return out
