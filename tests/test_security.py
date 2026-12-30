"""安全基元测试：scrypt、签名 cookie、登录锁定。"""
from app.security import (scrypt_hash, scrypt_verify, consteq, new_hex,
                          SignedCookie, LoginLockout)


def test_scrypt_roundtrip():
    salt = new_hex(16)
    h = scrypt_hash("s3cret-pass", salt)
    assert scrypt_verify("s3cret-pass", salt, h)
    assert not scrypt_verify("wrong", salt, h)


def test_signed_cookie_roundtrip_and_tamper():
    s = SignedCookie("topsecret", "admin_s")
    tok = s.issue("sess-123", ttl_seconds=60)
    assert s.verify(tok) == "sess-123"
    assert s.verify(tok[:-1] + ("0" if tok[-1] != "0" else "1")) is None  # 篡改
    assert s.verify("garbage") is None


def test_signed_cookie_expiry():
    s = SignedCookie("topsecret", "admin_s")
    import app.security as sec
    real_time = sec.time.time
    tok = s.issue("v", ttl_seconds=10)
    sec.time.time = lambda: real_time() + 11
    try:
        assert s.verify(tok) is None
    finally:
        sec.time.time = real_time


def test_login_lockout():
    lk = LoginLockout(fails=3, seconds=60)
    assert not lk.locked
    lk.register_fail()
    lk.register_fail()
    assert not lk.locked
    lk.register_fail()
    assert lk.locked and lk.retry_after > 0
    lk.reset()
    assert not lk.locked


def test_consteq():
    assert consteq("a" * 64, "a" * 64)
    assert not consteq("a" * 64, "b" * 64)
