"""安全基元：scrypt 密码哈希、签名 cookie、CSRF、登录锁定。全部标准库。"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def consteq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def scrypt_hash(password: str, salt: str, n: int = 2**14, r: int = 8, p: int = 1) -> str:
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"),
                            n=n, r=r, p=p, dklen=32)
    return digest.hex()


def scrypt_verify(password: str, salt: str, expected_hex: str) -> bool:
    return consteq(scrypt_hash(password, salt), expected_hex)


class SignedCookie:
    """HMAC 签名的不透明会话令牌：<value>.<sig>。"""

    def __init__(self, server_secret: str, cookie_name: str):
        self._secret = server_secret.encode()
        self._name = cookie_name

    def issue(self, value: str, ttl_seconds: int) -> str:
        exp = str(int(time.time()) + ttl_seconds)
        payload = f"{value}|{exp}"
        sig = hmac.new(self._secret, payload.encode(), hashlib.sha256).hexdigest()
        return f"{payload}|{sig}"

    def verify(self, cookie_value: str) -> str | None:
        try:
            payload, sig = cookie_value.rsplit("|", 1)
        except ValueError:
            return None
        expect = hmac.new(self._secret, payload.encode(), hashlib.sha256).hexdigest()
        if not consteq(sig, expect):
            return None
        try:
            value, exp = payload.rsplit("|", 1)
            if int(exp) < time.time():
                return None
            return value
        except ValueError:
            return None


class LoginLockout:
    """连续失败 N 次 → 锁定 M 秒。"""

    def __init__(self, fails: int = 5, seconds: int = 600, now_fn=time.time):
        self._fails = fails
        self._seconds = seconds
        self._now = now_fn
        self._count = 0
        self._locked_until = 0.0

    @property
    def locked(self) -> bool:
        return self._now() < self._locked_until

    @property
    def retry_after(self) -> int:
        return max(0, int(self._locked_until - self._now()))

    def register_fail(self) -> None:
        self._count += 1
        if self._count >= self._fails:
            self._locked_until = self._now() + self._seconds
            self._count = 0

    def reset(self) -> None:
        self._count = 0
        self._locked_until = 0.0


def new_token(nbytes: int = 24) -> str:
    return secrets.token_urlsafe(nbytes)


def new_hex(nbytes: int = 16) -> str:
    return secrets.token_hex(nbytes)

# ── 密钥文件加密落盘（v2.2）────────────────────────────
MAGIC = b"ADRM1"  # agentDAC 加密文件魔数（版本1）

def derive_filekey(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode("utf-8"), salt=salt,
                          n=2**14, r=8, p=1, dklen=32)

def encrypt_blob(plain: bytes, passphrase: str) -> bytes:
    """AES-256-GCM。格式: MAGIC + salt(16) + nonce(12) + 密文+tag"""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, nonce = os.urandom(16), os.urandom(12)
    key = derive_filekey(passphrase, salt)
    return MAGIC + salt + nonce + AESGCM(key).encrypt(nonce, plain, salt)

def decrypt_blob(blob: bytes, passphrase: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if not blob.startswith(MAGIC):
        raise ValueError("not_encrypted")
    salt, nonce = blob[len(MAGIC):len(MAGIC)+16], blob[len(MAGIC)+16:len(MAGIC)+28]
    key = derive_filekey(passphrase, salt)
    return AESGCM(key).decrypt(nonce, blob[len(MAGIC)+28:], salt)

def is_encrypted(blob: bytes) -> bool:
    return blob.startswith(MAGIC)
