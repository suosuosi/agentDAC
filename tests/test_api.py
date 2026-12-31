import hashlib
import json
import time

import pyotp
import pytest
from fastapi.testclient import TestClient

import app.config as config_mod
import app.drivers as drivers_mod
from app.drivers.base import GrantCredential
from app.main import create_app

TOKEN = "testtoken"
SECRET = pyotp.random_base32()


class MockDriver:
    calls: list[tuple] = []

    def __init__(self, device, params):
        self.device = device

    def grant(self, device, ttl_minutes):
        gid = f"{device.name}-{len(MockDriver.calls)}"
        MockDriver.calls.append(("grant", device.name, gid))
        return GrantCredential(
            type="key", grant_id=gid, device=device.name,
            expires="2030-01-01T00:00:00+00:00",
            private_key="TESTKEY", user=device.user,
            pubkey_line=f"mock-line-{gid}", key_fp="FP:1",
        )

    def revoke(self, device, grant_record):
        MockDriver.calls.append(("revoke", device.name, grant_record.get("grant_id")))

    def sweep(self, device, active):
        return []


@pytest.fixture
def client(tmp_path, monkeypatch):
    # 注册测试驱动（v2 config 接受任意驱动名；未知驱动在 create_driver 报错）
    drivers_mod.DRIVER_CLASSES["mock"] = MockDriver
    MockDriver.calls.clear()

    data = tmp_path / "data"
    data.mkdir()
    (data / "totp.secret").write_text(SECRET + "\n", encoding="utf-8")
    config = {
        "listen": "0.0.0.0:8929",
        "token_sha256": hashlib.sha256(TOKEN.encode()).hexdigest(),
        "totp": {"enabled": True, "window": 1,
                 "lockout": {"fails": 5, "seconds": 600}},
        "default_ttl_minutes": 15,
        "devices": [
            {"name": name, "host": "192.168.1.9", "port": 22, "user": "root",
             "driver": "mock", "ttl_minutes": 15, "params": {},
             "allow_full_grant": True, "escape_driver": "mock"}
            for name in ("unraid", "immortalwrt", "routeros")
        ],
    }
    (data / "config.json").write_text(json.dumps(config), encoding="utf-8")

    app = create_app(str(data), enable_reaper=False)
    with TestClient(app) as c:
        yield c


def bearer(tok=TOKEN):
    return {"Authorization": f"Bearer {tok}"}


def code_for(step_offset: int = 0) -> str:
    """当前 30 秒窗口 +step_offset 步的验证码。
    按窗口计数取码（不按秒偏移）：秒位在窗口末尾时 +31 秒会跳出 ±1 校验窗，
    造成约 1/30 概率的偶发 401——历史抖动根因。"""
    return pyotp.HOTP(SECRET).at(int(time.time() // 30) + step_offset)


def test_healthz(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"ok": True, "version": "3.2.0"}


def test_status_requires_token(client):
    assert client.get("/v1/status").status_code == 401
    assert client.get("/v1/status", headers=bearer("wrong")).status_code == 401
    r = client.get("/v1/status", headers=bearer())
    assert r.status_code == 200
    assert len(r.json()["devices"]) == 3
    # v3：设备元数据随状态下发
    d = r.json()["devices"][0]
    assert {"totp_required", "time_minutes", "cmd_mode"} <= set(d.keys())


def test_grant_requires_totp(client):
    r = client.post("/v1/grant", headers=bearer(),
                    json={"device": "unraid"})
    assert r.status_code == 401
    assert r.json()["error"] == "totp_missing"


def test_grant_wrong_totp(client):
    r = client.post("/v1/grant", headers={**bearer(), "X-TOTP": "000000"},
                    json={"device": "unraid"})
    assert r.status_code == 401
    assert r.json()["error"] in ("totp_invalid", "totp_reused")


def test_grant_success_and_single_use(client):
    """评审修复项验证：同一码批准一台后，第二台复用同码 → 拒绝。"""
    code = code_for()
    r1 = client.post("/v1/grant", headers={**bearer(), "X-TOTP": code},
                     json={"device": "unraid"})
    assert r1.status_code == 200
    assert r1.json()["type"] == "key"
    assert r1.json()["key"] == "TESTKEY"

    r2 = client.post("/v1/grant", headers={**bearer(), "X-TOTP": code},
                     json={"device": "immortalwrt"})
    assert r2.status_code == 401
    assert r2.json()["error"] == "totp_reused"

    # 新时间窗的码可授权下一台（T0 已被消费，用 T0+1）
    c3 = pyotp.HOTP(SECRET).at(int(time.time() // 30) + 1)
    r3 = client.post("/v1/grant", headers={**bearer(), "X-TOTP": c3},
                     json={"device": "immortalwrt"})
    assert r3.status_code == 200


def test_duplicate_device_409(client):
    c1 = code_for()
    r1 = client.post("/v1/grant", headers={**bearer(), "X-TOTP": c1},
                     json={"device": "unraid"})
    assert r1.status_code == 200
    c2 = code_for(1)  # 下一窗口新码（T0 已消费）
    r2 = client.post("/v1/grant", headers={**bearer(), "X-TOTP": c2},
                     json={"device": "unraid"})
    assert r2.status_code == 409
    assert r2.json()["error"] == "active_grant_exists"


def test_unknown_device(client):
    r = client.post("/v1/grant", headers={**bearer(), "X-TOTP": code_for()},
                    json={"device": "nope"})
    assert r.status_code == 400
    assert r.json()["error"] == "unknown_device"


def test_revoke_flow(client):
    c1 = code_for()
    client.post("/v1/grant", headers={**bearer(), "X-TOTP": c1},
                json={"device": "unraid"})
    c2 = code_for(1)
    r = client.post("/v1/revoke", headers={**bearer(), "X-TOTP": c2},
                    json={"device": "unraid"})
    assert r.status_code == 200
    assert r.json()["revoked"] is True
    # 再次撤销 → 404
    c3 = code_for(-1)  # T0-1 窗口未被消费
    r2 = client.post("/v1/revoke", headers={**bearer(), "X-TOTP": c3},
                     json={"device": "unraid"})
    assert r2.status_code == 404


def test_no_enroll_endpoint(client):
    """评审修复项验证：TOTP 注册端点必须不存在（管理仅限本地 CLI）。"""
    r = client.post("/v1/enroll/totp", headers=bearer(), json={})
    assert r.status_code == 404


def test_audit_after_grant(client):
    c1 = code_for()
    client.post("/v1/grant", headers={**bearer(), "X-TOTP": c1},
                json={"device": "routeros"})
    r = client.get("/v1/audit?limit=10", headers=bearer())
    assert r.status_code == 200
    events = [x["event"] for x in r.json()["lines"]]
    assert "grant" in events
    # 审计永不记录 TOTP 码
    assert all("X-TOTP" not in json.dumps(x) for x in r.json()["lines"])
