"""会话管理（v3：每设备一窗；内存态，fail-safe closed：容器重启 = 全部会话失效）。

- 一个 client 在一台设备上最多一个活跃窗口
- ttl_minutes=None 表示不限时（用户显式关闭时间限制）；容器重启即清
- 每日配额按 client 计
"""
from __future__ import annotations

import secrets
import threading
import time
from datetime import datetime, timezone


class SessionError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class SessionManager:
    def __init__(self, now_fn=time.time):
        self._s: dict[str, dict] = {}
        self._lock = threading.Lock()
        self._now = now_fn
        self._quota: dict[str, dict] = {}   # client -> {"date": "YYYY-MM-DD", "count": n}

    def quota_used_today(self, client: str) -> int:
        from datetime import date
        entry = self._quota.get(client, {})
        if entry.get("date") != date.today().isoformat():
            return 0
        return entry.get("count", 0)

    def create(self, client: str, device: str, stype: str,
               ttl_minutes: int | None, daily_limit: int | None = None) -> dict:
        with self._lock:
            for sid, s in self._s.items():
                if (s["client"] == client and s["device"] == device
                        and not self._expired(s)):
                    raise SessionError("session_exists")
            if daily_limit is not None and self.quota_used_today(client) >= daily_limit:
                raise SessionError("quota_exceeded")
            sid = secrets.token_urlsafe(16)
            now = self._now()
            rec = {
                "session_id": sid, "client": client, "device": device, "type": stype,
                "created": now,
                "expires": (now + ttl_minutes * 60) if ttl_minutes else None,
            }
            self._s[sid] = rec
            from datetime import date
            today = date.today().isoformat()
            entry = self._quota.setdefault(client, {"date": today, "count": 0})
            if entry["date"] != today:
                entry["date"], entry["count"] = today, 0
            entry["count"] += 1
            return dict(rec)

    def _expired(self, s: dict) -> bool:
        return s["expires"] is not None and self._now() >= s["expires"]

    def get(self, sid: str) -> dict:
        with self._lock:
            s = self._s.get(sid)
            if s is None:
                raise SessionError("session_not_found")
            if self._expired(s):
                del self._s[sid]
                raise SessionError("session_expired")
            return dict(s)

    def get_for_client(self, sid: str, client: str) -> dict:
        s = self.get(sid)
        if s["client"] != client:
            raise SessionError("session_owner_mismatch")
        return s

    def close(self, sid: str) -> None:
        with self._lock:
            self._s.pop(sid, None)

    def close_for_client(self, client: str) -> None:
        with self._lock:
            for sid in [k for k, v in self._s.items() if v["client"] == client]:
                self._s.pop(sid, None)

    def close_for_device(self, device: str) -> list[str]:
        """设备删除时关闭其全部会话。返回被关闭的 session_id。"""
        with self._lock:
            closed = [sid for sid, s in self._s.items() if s["device"] == device]
            for sid in closed:
                self._s.pop(sid, None)
            return closed

    def all(self) -> list[dict]:
        """仅返回活跃窗口（顺带清尸：过期记录原地删除）。
        v3.2.2 修复：此前过期会话也出现在 status/设备页——agent 误以为窗口还活着。"""
        with self._lock:
            dead = [sid for sid, s in self._s.items() if self._expired(s)]
            for sid in dead:
                self._s.pop(sid, None)
            return [dict(v) for v in self._s.values()]


def iso(ts: float | None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).astimezone().isoformat(timespec="seconds")
