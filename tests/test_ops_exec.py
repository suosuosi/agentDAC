"""v3 操作代理核心测试：会话（每设备+按需TOTP+设备窗口）/exec 三道门/
raw 自由命令/黑名单/注入防线/自保护/配额/scope。"""
import hashlib
import json
import time

import pyotp
import pytest
from fastapi.testclient import TestClient

import app.drivers as drivers_mod
from app.main import create_app

SECRET = pyotp.random_base32()
TOKEN = "agent-token-1"


class FakeExecDriver:
    def __init__(self, device, params):
        pass

    def exec(self, command, timeout=10, max_bytes=256 * 1024):
        return {"rc": 0, "output": f"OUT:{command}", "stderr_tail": ""}


class EscapeMock:
    def __init__(self, device, params):
        pass

    def grant(self, device, ttl):
        from app.drivers.base import GrantCredential
        return GrantCredential(type="key", grant_id=f"{device.name}-esc",
                               device=device.name, expires="2030-01-01T00:00:00+00:00",
                               private_key="K", user=device.user,
                               pubkey_line="esc-line", key_fp="FP")

    def revoke(self, device, rec):
        pass


_win = {"n": -1}


def make_client(tmp_path, *, sessions_per_day=20, devices=None, ops=None,
                extra_client=None):
    _win["n"] = -1
    drivers_mod.DRIVER_CLASSES["fake-exec"] = FakeExecDriver
    drivers_mod.DRIVER_CLASSES["escape-mock"] = EscapeMock
    clients = [{"name": "vm-agent",
                "token_sha256": hashlib.sha256(TOKEN.encode()).hexdigest(),
                "devices": ["fake1"], "allowed_ops": ["fake1/*"], "enabled": True}]
    if extra_client:
        clients.append(extra_client)
    config = {
        "listen": "0.0.0.0:8929",
        "totp": {"enabled": True, "window": 30,
                 "lockout": {"fails": 5, "seconds": 600}},
        "quotas": {"sessions_per_day": sessions_per_day},
        "clients": clients,
        "ops": ops if ops is not None else [
            {"name": "fake_echo", "device": "fake1", "template": "echo {msg}",
             "risk": "read", "params": {"msg": "^[A-Za-z0-9 ]+$"}},
            {"name": "fake_write", "device": "fake1", "template": "touch {path}",
             "risk": "write", "params": {"path": "^[A-Za-z0-9/._-]+$"}},
            {"name": "fake2_op", "device": "fake2", "template": "echo {x}",
             "risk": "read", "params": {"x": "^[a-z]+$"}},
            {"name": "fake_docker", "device": "fake1",
             "template": "docker restart {container}", "risk": "write",
             "params": {"container": "^[A-Za-z0-9_-]+$"}},
        ],
        "devices": devices if devices is not None else [
            {"name": "fake1", "host": "127.0.0.1", "driver": "fake-exec",
             "params": {"broker_key": "/k"}},
            {"name": "fake2", "host": "127.0.0.1", "driver": "fake-exec",
             "params": {"broker_key": "/k"}},
        ],
    }
    data = tmp_path / "data"
    data.mkdir(exist_ok=True)
    (data / "totp.secret").write_text(SECRET + "\n", encoding="utf-8")
    (data / "config.json").write_text(json.dumps(config), encoding="utf-8")
    app = create_app(str(data), enable_reaper=False)
    return TestClient(app)


def bearer(tok=TOKEN):
    return {"Authorization": f"Bearer {tok}"}


def open_session(client, stype="read", tok=TOKEN, device="fake1", t0=None,
                 use_totp=True):
    _win["n"] += 1
    code = pyotp.HOTP(SECRET).at(int((t0 or time.time()) // 30) + _win["n"])
    headers = {**bearer(tok), "X-TOTP": code} if use_totp else bearer(tok)
    return client.post("/v1/session", headers=headers,
                       json={"device": device, "type": stype})


def test_session_requires_totp_when_device_enabled(tmp_path):
    c = make_client(tmp_path)   # fake1 默认 totp_required=True
    r = c.post("/v1/session", headers=bearer(), json={"device": "fake1", "type": "read"})
    assert r.status_code == 401 and r.json()["error"] == "totp_missing"


def test_session_no_totp_when_device_disabled_gate(tmp_path):
    """设备关验证码 → 免码开会话，TTL 来自设备时间限制（默认 5 分钟）。"""
    devices = [{"name": "fake1", "host": "127.0.0.1", "driver": "fake-exec",
                "params": {"broker_key": "/k"}, "totp_required": False,
                "time_minutes": 5}]
    c = make_client(tmp_path, devices=devices)
    r = open_session(c, "read", use_totp=False)
    assert r.status_code == 200
    body = r.json()
    assert body["device"] == "fake1" and body["ttl_minutes"] == 5
    assert body["expires"] is not None


def test_session_unlimited_window(tmp_path):
    """时间限制关 → 窗口不限时（expires=None）。"""
    devices = [{"name": "fake1", "host": "127.0.0.1", "driver": "fake-exec",
                "params": {"broker_key": "/k"}, "totp_required": False,
                "time_minutes": None}]
    c = make_client(tmp_path, devices=devices)
    r = open_session(c, "write", use_totp=False)
    assert r.status_code == 200 and r.json()["expires"] is None


def test_exec_read_flow(tmp_path):
    c = make_client(tmp_path)
    sid = open_session(c, "read").json()["session_id"]
    r = c.post("/v1/exec", headers=bearer(),
               json={"session_id": sid, "op": "fake_echo", "params": {"msg": "hello"}})
    assert r.status_code == 200
    assert r.json()["output"] == "OUT:echo hello"
    assert r.json()["rc"] == 0


def test_exec_without_session_denied_when_totp_on(tmp_path):
    c = make_client(tmp_path)
    r = c.post("/v1/exec", headers=bearer(),
               json={"session_id": "", "op": "fake_echo", "params": {"msg": "hi"}})
    assert r.status_code in (401, 404) and r.json()["error"] in (
        "session_not_found", "session_missing")


def test_exec_free_when_totp_off(tmp_path):
    """验证码关 + 命令白名单：token 直接执行，无需会话。"""
    devices = [{"name": "fake1", "host": "127.0.0.1", "driver": "fake-exec",
                "params": {"broker_key": "/k"}, "totp_required": False,
                "time_minutes": None}]
    c = make_client(tmp_path, devices=devices)
    r = c.post("/v1/exec", headers=bearer(),
               json={"op": "fake_echo", "params": {"msg": "hi"}})
    assert r.status_code == 200 and r.json()["output"] == "OUT:echo hi"


def test_injection_samples_denied(tmp_path):
    c = make_client(tmp_path)
    sid = open_session(c, "read").json()["session_id"]
    for bad in ["a; rm -rf /", "a|cat", "a$(x)", "a`x`", "a\nb", "a{x}", "a>b", "a'b"]:
        r = c.post("/v1/exec", headers=bearer(),
                   json={"session_id": sid, "op": "fake_echo", "params": {"msg": bad}})
        assert r.status_code == 400, f"{bad!r} 应被拒绝"
        assert r.json()["error"] == "param_invalid"


def test_op_disabled_enforced(tmp_path):
    """回归（v3 审查）：v2.2.2 中 op.enabled 检查在死代码里从未生效。"""
    ops = [{"name": "off_op", "device": "fake1", "template": "echo hi",
            "risk": "read", "params": {}, "enabled": False}]
    c = make_client(tmp_path, ops=ops)
    sid = open_session(c, "read").json()["session_id"]
    r = c.post("/v1/exec", headers=bearer(),
               json={"session_id": sid, "op": "off_op", "params": {}})
    assert r.status_code == 403 and r.json()["error"] == "op_disabled"


def test_raw_exec_gating(tmp_path):
    """raw 自由命令：白名单模式拒绝；不限/黑名单模式可用。"""
    raw = {"name": "fake1_raw_exec", "device": "fake1", "template": "{cmd}",
           "raw": True, "risk": "write", "params": {"cmd": ""}}
    # 白名单模式（默认）→ 拒绝
    c = make_client(tmp_path, ops=[raw])
    sid = open_session(c, "write").json()["session_id"]
    r = c.post("/v1/exec", headers=bearer(),
               json={"session_id": sid, "op": "fake1_raw_exec",
                     "params": {"cmd": "uname -a"}})
    assert r.status_code == 403 and r.json()["error"] == "raw_exec_disabled"
    # 不限模式 → 可用（含元字符的命令也放行）
    devices = [{"name": "fake1", "host": "127.0.0.1", "driver": "fake-exec",
                "params": {"broker_key": "/k"}, "totp_required": False,
                "cmd_mode": "off", "time_minutes": None},
               {"name": "fake2", "host": "127.0.0.1", "driver": "fake-exec",
                "params": {"broker_key": "/k"}, "totp_required": False}]
    c2 = make_client(tmp_path, devices=devices, ops=[raw])
    r2 = c2.post("/v1/exec", headers=bearer(),
                 json={"op": "fake1_raw_exec", "params": {"cmd": "ps aux | grep ssh"}})
    assert r2.status_code == 200 and "OUT:ps aux | grep ssh" in r2.json()["output"]


def test_blacklist_mode_blocks_dangerous(tmp_path):
    """黑名单模式：自由命令命中规则拒绝；未命中放行；模板命令同样过黑名单。"""
    devices = [{"name": "fake1", "host": "127.0.0.1", "driver": "fake-exec",
                "params": {"broker_key": "/k"}, "totp_required": False,
                "cmd_mode": "blacklist", "time_minutes": None,
                "blacklist": ["rm -rf", "mkfs", "shutdown"]},
               {"name": "fake2", "host": "127.0.0.1", "driver": "fake-exec",
                "params": {"broker_key": "/k"}, "totp_required": False,
                "time_minutes": None}]
    ops = [{"name": "fake1_raw_exec", "device": "fake1", "template": "{cmd}",
            "raw": True, "risk": "write", "params": {"cmd": ""}},
           {"name": "fake_write", "device": "fake1", "template": "touch {path}",
            "risk": "write", "params": {"path": "^[A-Za-z0-9/._-]+$"}}]
    c = make_client(tmp_path, devices=devices, ops=ops)
    r1 = c.post("/v1/exec", headers=bearer(),
                json={"op": "fake1_raw_exec", "params": {"cmd": "rm -rf /tmp/x"}})
    assert r1.status_code == 403 and r1.json()["error"] == "blacklisted"
    r2 = c.post("/v1/exec", headers=bearer(),
                json={"op": "fake1_raw_exec", "params": {"cmd": "ls -la"}})
    assert r2.status_code == 200
    r3 = c.post("/v1/exec", headers=bearer(),
                json={"op": "fake_write", "params": {"path": "/tmp/mkfs.target"}})
    # 模板命令渲染结果同样过黑名单
    assert r3.status_code == 403 and r3.json()["error"] == "blacklisted"


def test_self_protect_denies_broker_target(tmp_path):
    """自保护拦截 → 403 self_protect_violation 且必须落审计
    （v3.2：此前静默 400 param_invalid 不留痕——2026-12-30 门控实测发现的缺口）。"""
    c = make_client(tmp_path)
    sid = open_session(c, "write").json()["session_id"]
    r = c.post("/v1/exec", headers=bearer(),
               json={"session_id": sid, "op": "fake_docker",
                     "params": {"container": "dsh-broker"}})
    assert r.status_code == 403 and r.json()["error"] == "self_protect_violation"
    lines = c.get("/v1/audit?limit=50", headers=bearer()).json()["lines"]
    hits = [l for l in lines if l.get("event") == "exec_denied"
            and l.get("reason") == "self_protect"]
    assert hits, "自保护拒绝必须落 exec_denied 审计"
    assert hits[-1]["op"] == "fake_docker" and hits[-1]["client"] == "vm-agent"
    r2 = c.post("/v1/exec", headers=bearer(),
                json={"session_id": sid, "op": "fake_docker",
                      "params": {"container": "openlist"}})
    assert r2.status_code == 200


def test_self_protect_blocks_op_definition(tmp_path):
    with pytest.raises(ValueError):
        make_client(tmp_path, ops=[
            {"name": "evil", "device": "fake1",
             "template": "docker exec dsh-broker sh -c {c}", "risk": "write",
             "params": {"c": "^[a-z ]+$"}},
        ])


def test_session_single_and_quota(tmp_path):
    c = make_client(tmp_path, sessions_per_day=2)
    r1 = open_session(c, "read")
    assert r1.status_code == 200
    # 同设备第二个会话（不同类型）→ 撞活跃窗口
    r2 = open_session(c, "write")
    assert r2.status_code == 409 and r2.json()["error"] == "session_exists"
    c.post("/v1/session/close", headers=bearer(),
           json={"session_id": r1.json()["session_id"]})
    r3 = open_session(c, "read")
    assert r3.status_code == 200
    c.post("/v1/session/close", headers=bearer(),
           json={"session_id": r3.json()["session_id"]})
    r4 = open_session(c, "read")
    assert r4.status_code == 429 and r4.json()["error"] == "quota_exceeded"


def test_write_on_read_session_denied(tmp_path):
    c = make_client(tmp_path)
    sid = open_session(c, "read").json()["session_id"]
    r = c.post("/v1/exec", headers=bearer(),
               json={"session_id": sid, "op": "fake_write", "params": {"path": "/tmp/x"}})
    assert r.status_code == 403 and r.json()["error"] == "write_needs_write_session"
    c.post("/v1/session/close", headers=bearer(), json={"session_id": sid})
    sid2 = open_session(c, "write").json()["session_id"]
    r2 = c.post("/v1/exec", headers=bearer(),
                json={"session_id": sid2, "op": "fake_write", "params": {"path": "/tmp/x"}})
    assert r2.status_code == 200


def test_session_per_device_isolation(tmp_path):
    """每设备一窗：scope 外设备直接拒开会话（fake1-only 助手开 fake2 → 拒绝）。"""
    devices = [{"name": "fake1", "host": "127.0.0.1", "driver": "fake-exec",
                "params": {"broker_key": "/k"}},
               {"name": "fake2", "host": "127.0.0.1", "driver": "fake-exec",
                "params": {"broker_key": "/k"}, "totp_required": False}]
    ops = [{"name": "fake2_op", "device": "fake2", "template": "echo {x}",
            "risk": "read", "params": {"x": "^[a-z]+$"}}]
    c = make_client(tmp_path, devices=devices, ops=ops)
    r = open_session(c, "read", device="fake2", use_totp=False)
    assert r.status_code == 403 and r.json()["error"] == "device_not_allowed"


def test_session_owner_mismatch(tmp_path):
    extra = {"name": "other", "token_sha256": hashlib.sha256(b"tok2").hexdigest(),
             "devices": ["fake1"], "allowed_ops": ["*"], "enabled": True}
    c = make_client(tmp_path, extra_client=extra)
    sid = open_session(c, "read").json()["session_id"]  # vm-agent 开的
    r = c.post("/v1/exec", headers=bearer("tok2"),
               json={"session_id": sid, "op": "fake_echo", "params": {"msg": "x"}})
    assert r.status_code == 403 and r.json()["error"] == "session_owner_mismatch"


def test_ops_meta_and_status_scope(tmp_path):
    """/v1/ops 带设备三道门元数据；/v1/status 按助手范围过滤设备（修泄漏）。"""
    c = make_client(tmp_path)
    r = c.get("/v1/ops", headers=bearer())
    assert r.status_code == 200
    body = r.json()
    assert body["ops"], "fake1 的操作应在列表中"
    assert all(o["device"] == "fake1" for o in body["ops"])  # scope 过滤 fake2
    assert all("needs_totp" in o and "window_minutes" in o for o in body["ops"])
    dev_meta = {d["name"]: d for d in body["devices"]}
    assert "fake2" not in dev_meta
    assert dev_meta["fake1"]["totp_required"] is True
    # status 同样只可见 fake1
    r2 = c.get("/v1/status", headers=bearer())
    names = [d["name"] for d in r2.json()["devices"]]
    assert names == ["fake1"]


def test_full_grant_disabled_by_default(tmp_path):
    c = make_client(tmp_path)
    code = pyotp.HOTP(SECRET).at(int(time.time() // 30))
    r = c.post("/v1/grant", headers={**bearer(), "X-TOTP": code},
               json={"device": "fake1"})
    assert r.status_code == 403 and r.json()["error"] == "full_grant_disabled"


def test_full_grant_with_escape_enabled(tmp_path):
    devices = [
        {"name": "fake1", "host": "127.0.0.1", "driver": "fake-exec",
         "params": {"broker_key": "/k"}},
        {"name": "fake2", "host": "127.0.0.1", "driver": "fake-exec",
         "params": {"broker_key": "/k"}, "allow_full_grant": True,
         "escape_driver": "escape-mock"},
    ]
    c = make_client(tmp_path, devices=devices)
    code = pyotp.HOTP(SECRET).at(int(time.time() // 30))
    r = c.post("/v1/grant", headers={**bearer(), "X-TOTP": code},
               json={"device": "fake2"})
    assert r.status_code == 200
    assert r.json()["grant_id"] == "fake2-esc"
