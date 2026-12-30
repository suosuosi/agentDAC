import time

import pyotp
import pytest

from app.totp import TotpError, TotpVerifier


class Clock:
    """可控时钟。"""

    def __init__(self, t: float | None = None):
        self.t = t or time.time()

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float):
        self.t += seconds


def code_for(secret: str, t: float) -> str:
    return pyotp.HOTP(secret).at(int(t // 30))


def test_valid_then_single_use():
    clock = Clock()
    secret = pyotp.random_base32()
    v = TotpVerifier(secret, now_fn=clock)
    code = code_for(secret, clock.t)

    v.verify(code)  # 第一次成功

    with pytest.raises(TotpError) as e:
        v.verify(code)  # 同码重放 → 拒绝
    assert e.value.code == "totp_reused"


def test_reuse_blocked_even_after_window_shift():
    clock = Clock()
    secret = pyotp.random_base32()
    v = TotpVerifier(secret, now_fn=clock)
    code = code_for(secret, clock.t)
    v.verify(code)
    clock.advance(10)  # 仍在 ±1 窗口内
    with pytest.raises(TotpError) as e:
        v.verify(code)
    assert e.value.code == "totp_reused"


def test_window_tolerance():
    clock = Clock()
    secret = pyotp.random_base32()
    v = TotpVerifier(secret, window=1, now_fn=clock)
    # 用「下一窗口」的码，也应验证通过（±1 容差）
    next_code = pyotp.HOTP(secret).at(int(clock.t // 30) + 1)
    v.verify(next_code)


def test_invalid_code():
    clock = Clock()
    v = TotpVerifier(pyotp.random_base32(), now_fn=clock)
    with pytest.raises(TotpError) as e:
        v.verify("000000")  # 几乎不可能撞上真码
    assert e.value.code in ("totp_invalid", "totp_reused")


def test_missing_code():
    v = TotpVerifier(pyotp.random_base32(), now_fn=time.time)
    with pytest.raises(TotpError) as e:
        v.verify(None)
    assert e.value.code == "totp_missing"


def test_lockout_after_5_fails():
    clock = Clock()
    secret = pyotp.random_base32()
    v = TotpVerifier(secret, lockout_fails=5, lockout_seconds=600, now_fn=clock)
    for _ in range(5):
        with pytest.raises(TotpError):
            v.verify("999999")
    assert v.locked

    # 锁定期内，即使验证码正确也拒绝
    good = code_for(secret, clock.t)
    with pytest.raises(TotpError) as e:
        v.verify(good)
    assert e.value.code == "locked"
    assert e.value.retry_after > 0

    # 锁定过期后恢复（用当前时间窗的新码）
    clock.advance(601)
    v.verify(code_for(secret, clock.t))


def test_success_resets_fail_counter():
    clock = Clock()
    secret = pyotp.random_base32()
    v = TotpVerifier(secret, lockout_fails=3, lockout_seconds=600, now_fn=clock)
    for _ in range(2):
        with pytest.raises(TotpError):
            v.verify("999999")
    v.verify(code_for(secret, clock.t))   # 成功清零
    for _ in range(2):
        with pytest.raises(TotpError):
            v.verify("999999")
    # 若未清零，这里已经锁定；能正常验证说明计数被重置
    v.verify(pyotp.HOTP(secret).at(int(clock.t // 30) + 1))
