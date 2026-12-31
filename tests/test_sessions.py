"""会话生命周期回归（v3.2.2）：
外部 agent 报「过期会话死锁」——复现证明 open/close 链路本身不卡，
真因是 all() 把过期会话当活窗展示（幽灵窗口）误导 agent。本文件锁死三条：
① 过期会话不挡新窗 ② status 不再显示幽灵 ③ close 过期会话优雅成功。"""
import time

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.sessions import SessionError, SessionManager

SECRET = None  # 复用 test_ops_exec 的套件太重，这里直接造最小 app


def _manager():
    fake = {"t": 1000.0}
    return SessionManager(now_fn=lambda: fake["t"]), fake


def test_expired_session_does_not_block_open():
    """回归（v3.2.2 死锁报告）：过期会话必须放行新窗。"""
    m, fake = _manager()
    r1 = m.create("agent-a", "rt1", "read", 5, daily_limit=20)
    fake["t"] += 360                       # 过期
    with pytest.raises(SessionError) as e:
        m.get_for_client(r1["session_id"], "agent-a")
    assert e.value.code == "session_expired"
    with pytest.raises(SessionError):      # 二次访问=记录已清
        m.get_for_client(r1["session_id"], "agent-a")
    r2 = m.create("agent-a", "rt1", "write", 5, daily_limit=20)
    assert r2["session_id"] != r1["session_id"]   # 新窗立即成功——无死锁


def test_all_purges_expired_ghosts():
    """回归（v3.2.2 幽灵窗口）：status/设备页不得把过期会话当活窗展示。"""
    m, fake = _manager()
    ghost = m.create("agent-a", "rt1", "read", 5, daily_limit=20)
    fake["t"] += 360
    m.create("agent-a", "fake2", "read", 5, daily_limit=20)
    listed = m.all()
    ids = [s["session_id"] for s in listed]
    assert ghost["session_id"] not in ids, "过期会话不得出现在会话列表"
    assert len(ids) == 1


def test_expired_close_is_graceful_via_api(tmp_path, monkeypatch):
    """API 级：close 过期会话 → 200 {"closed": true}，随后 open 立即成功。"""
    import hashlib
    import json as _json
    import os

    import pyotp

    class FakeExec:
        def __init__(self, device, params):
            pass

        def exec(self, command, timeout=10, max_bytes=256 * 1024):
            return {"rc": 0, "output": "OUT", "stderr_tail": ""}

    import app.drivers as drivers_mod
    drivers_mod.DRIVER_CLASSES["fake-exec"] = FakeExec
    monkeypatch.setenv("AGENTDAC_SEED_WAIT", "0")
    secret = pyotp.random_base32()
    token = "sess-tok"
    config = {
        "listen": "0.0.0.0:8929",
        "totp": {"enabled": True, "window": 30,
                 "lockout": {"fails": 5, "seconds": 600}},
        "quotas": {"sessions_per_day": 20},
        "clients": [{"name": "agent-a",
                     "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
                     "devices": ["*"], "allowed_ops": ["*"], "enabled": True}],
        "ops": [{"name": "echo", "device": "d1", "template": "echo {m}",
                 "risk": "read", "params": {"m": "^[a-z]+$"}}],
        "devices": [{"name": "d1", "host": "127.0.0.1", "driver": "fake-exec",
                     "params": {"broker_key": "/k"}, "window_minutes": 5}],
    }
    data = tmp_path / "data"
    data.mkdir()
    (data / "totp.secret").write_text(secret + "\n", encoding="utf-8")
    (data / "config.json").write_text(_json.dumps(config), encoding="utf-8")
    app = create_app(str(data), enable_reaper=False)
    c = TestClient(app)
    h = {"Authorization": f"Bearer {token}"}

    t0 = int(time.time() // 30)     # TOTP 计数器=当前时间桶（与线上一致）
    code = pyotp.HOTP(secret).at(t0)
    r = c.post("/v1/session", headers={**h, "X-TOTP": code},
               json={"device": "d1", "type": "read"})
    assert r.status_code == 200
    sid = r.json()["session_id"]

    # 时间快进：会话过期（白盒拨 SessionManager 时钟）
    app.state.broker.sessions._now = lambda: time.time() + 360

    # close 过期会话 → 优雅成功（此前报 session_expired 误导 agent）
    r_close = c.post("/v1/session/close", headers=h, json={"session_id": sid})
    assert r_close.status_code == 200
    assert r_close.json() == {"closed": True, "was_expired": True}

    # exec 门：过期/已清尸会话 fail-closed（close 先行时记录已被清，故 not_found）
    r_exec = c.post("/v1/exec", headers=h,
                    json={"session_id": sid, "op": "echo", "params": {"m": "hi"}})
    assert r_exec.status_code == 404 and r_exec.json()["error"] == "session_not_found"

    # 新窗立即放行（死锁报告的直接反例）
    code2 = pyotp.HOTP(secret).at(t0 + 1)
    r2 = c.post("/v1/session", headers={**h, "X-TOTP": code2},
                json={"device": "d1", "type": "write"})
    assert r2.status_code == 200 and r2.json()["type"] == "write"

    # status 不含幽灵
    r_status = c.get("/v1/session", headers=h)
    assert all(s["session_id"] != sid for s in r_status.json()["sessions"])
