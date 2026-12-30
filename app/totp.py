"""TOTP 验证器：RFC 6238 + 单次有效（防重放）+ 全局连续失败锁定。

评审修订项（详细设计 v1.1）：
- 码单次有效：验证成功即消费对应时间步，同窗口内复用直接拒绝
- 连续失败 5 次 → 全局锁 10 分钟（423）
"""
from __future__ import annotations

import hmac
import time

import pyotp

STEP = 30


class TotpError(Exception):
    """code ∈ {totp_missing, totp_invalid, totp_reused, locked}"""

    def __init__(self, code: str, retry_after: int | None = None):
        super().__init__(code)
        self.code = code
        self.retry_after = retry_after


class TotpVerifier:
    def __init__(
        self,
        secret: str,
        window: int = 1,
        lockout_fails: int = 5,
        lockout_seconds: int = 600,
        now_fn=time.time,
    ):
        self._hotp = pyotp.HOTP(secret.strip().replace(" ", ""))
        self._window = max(0, int(window))
        self._lockout_fails = max(1, int(lockout_fails))
        self._lockout_seconds = int(lockout_seconds)
        self._now = now_fn
        self._used: set[int] = set()   # 已消费的时间步
        self._fails = 0
        self._locked_until = 0.0

    # --- 状态查询 ---
    @property
    def locked(self) -> bool:
        return self._now() < self._locked_until

    @property
    def retry_after(self) -> int:
        return max(0, int(self._locked_until - self._now()))

    # --- 主入口：校验失败抛 TotpError，成功无异常并消费时间步 ---
    def verify(self, code: str | None) -> None:
        now = self._now()
        if self.locked:
            raise TotpError("locked", retry_after=self.retry_after)

        if code is None:
            self._register_fail(now)
            raise TotpError("totp_missing")

        code = code.strip()
        if not (code.isdigit() and len(code) in (6, 8)):
            self._register_fail(now)
            raise TotpError("totp_invalid")

        base = int(now // STEP)
        matched: int | None = None
        for offset in range(-self._window, self._window + 1):
            counter = base + offset
            if counter < 0:
                continue
            generated = self._hotp.at(counter)
            if hmac.compare_digest(generated, code):
                matched = counter
                break

        if matched is None:
            self._register_fail(now)
            raise TotpError("totp_invalid")

        if matched in self._used:
            # 重放：码对，但本时间步已被消费
            raise TotpError("totp_reused")

        # 成功：消费时间步、清零失败计数
        self._used.add(matched)
        cutoff = base - self._window - 2
        self._used = {c for c in self._used if c >= cutoff}
        self._fails = 0

    def _register_fail(self, now: float) -> None:
        self._fails += 1
        if self._fails >= self._lockout_fails:
            self._locked_until = now + self._lockout_seconds
