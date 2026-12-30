import pytest

from app.config import Device
from app.drivers.temp_account import TempAccountDriver
from tests.fakes import FakeRouterOS


@pytest.fixture
def env():
    users = {"agent": {"group": "read", "address": "", "keys": ["vm-self-key"]},
             "broker": {"group": "full", "address": "192.168.1.0/24",
                        "keys": ["broker-long-pub"]}}
    files: dict[str, str] = {}
    device = Device(name="routeros", host="192.168.1.1", port=22, user="broker",
                    driver="temp-account", ttl_minutes=15,
                    params={"broker_key": "/data/devices/routeros/broker_key",
                            "temp_user_prefix": "tmp-broker-",
                            "temp_group": "full",
                            "temp_user_address": "192.168.1.0/24"})
    drv = TempAccountDriver(device, device.params)
    fake = FakeRouterOS(users, files)
    import app.drivers.temp_account as mod
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(drv, "_client", lambda: fake)
    yield drv, fake, users, files
    monkeypatch.undo()


def test_grant_creates_temp_account(env):
    drv, fake, users, files = env
    cred = drv.grant(drv._device, 15)
    assert cred.type == "key"
    assert cred.temp_user.startswith("tmp-broker-")
    assert cred.temp_user in users
    assert users[cred.temp_user]["group"] == "full"
    assert users[cred.temp_user]["keys"], "一次性公钥应已导入"
    assert cred.private_key
    # 临时公钥文件已清理
    assert not any(f.startswith("pub-") for f in files)


def test_temp_account_address_restricted(env):
    drv, fake, users, files = env
    cred = drv.grant(drv._device, 15)
    assert users[cred.temp_user]["address"] == "192.168.1.0/24"


def test_revoke_removes_account(env):
    drv, fake, users, files = env
    cred = drv.grant(drv._device, 15)
    drv.revoke(drv._device, {"temp_user": cred.temp_user})
    assert cred.temp_user not in users


def test_revoke_idempotent_on_missing(env):
    drv, fake, users, files = env
    drv.revoke(drv._device, {"temp_user": "tmp-broker-gone"})  # 不存在 → 幂等跳过


def test_sweep_removes_stale_keeps_active(env):
    drv, fake, users, files = env
    c1 = drv.grant(drv._device, 15)
    c2 = drv.grant(drv._device, 15)
    removed = drv.sweep(drv._device, {c2.temp_user})
    assert c1.temp_user in removed
    assert c1.temp_user not in users
    assert c2.temp_user in users


def test_agent_read_account_never_touched(env):
    """v1.1 评审修复验证：临时账号驱动不得提权/动 agent 常驻账号。"""
    drv, fake, users, files = env
    before = dict(users["agent"])
    cred = drv.grant(drv._device, 15)
    drv.revoke(drv._device, {"temp_user": cred.temp_user})
    assert users["agent"]["group"] == before["group"] == "read"
    assert users["agent"]["keys"] == before["keys"]
