import pytest

from app.config import Device
from app.drivers.key_inject import KeyInjectDriver

AUTH_PATH = "/etc/dropbear/authorized_keys"


@pytest.fixture
def driver(tmp_path, monkeypatch):
    """内存态授权文件，monkeypatch 掉传输层。"""
    files = {"auth_keys": ""}   # 路径仅作记录
    device = Device(name="immortalwrt", host="192.168.1.20", port=22,
                    user="root", driver="key-inject", ttl_minutes=15,
                    params={"broker_key": "/data/devices/immortalwrt/broker_key",
                            "auth_keys_path": AUTH_PATH})
    drv = KeyInjectDriver(device, device.params)

    writes: list[list[str]] = []
    monkeypatch.setattr(drv, "_read_auth_keys", lambda: files["auth_keys"])
    def fake_write(lines):
        writes.append(list(lines))
        files["auth_keys"] = "\n".join(lines) + ("\n" if lines else "")
    monkeypatch.setattr(drv, "_write_auth_keys", fake_write)
    drv._writes = writes
    return drv, files


def test_grant_writes_temp_line(driver):
    drv, files = driver
    cred = drv.grant(drv._device, 15)
    assert cred.type == "key"
    assert cred.pubkey_line in files["auth_keys"]
    assert cred.pubkey_line.endswith(f"broker-grant-{cred.grant_id}")
    assert cred.private_key
    assert drv._writes == [[cred.pubkey_line]]


def test_revoke_removes_exact_line(driver):
    drv, files = driver
    cred = drv.grant(drv._device, 15)
    drv.revoke(drv._device, {"pubkey_line": cred.pubkey_line})
    assert cred.pubkey_line not in files["auth_keys"]


def test_revoke_idempotent(driver):
    drv, files = driver
    cred = drv.grant(drv._device, 15)
    drv.revoke(drv._device, {"pubkey_line": cred.pubkey_line})
    drv.revoke(drv._device, {"pubkey_line": cred.pubkey_line})  # 再删一次不报错


def test_sweep_removes_stale_keeps_active(driver):
    drv, files = driver
    c1 = drv.grant(drv._device, 15)
    c2 = drv.grant(drv._device, 15)
    removed = drv.sweep(drv._device, {c2.pubkey_line})
    assert c1.pubkey_line in removed
    assert c2.pubkey_line not in removed
    assert c2.pubkey_line in files["auth_keys"]
    assert c1.pubkey_line not in files["auth_keys"]


def test_sweep_keeps_non_broker_lines(driver):
    drv, files = driver
    files["auth_keys"] = "ssh-ed25519 AAAA zcode-lan\nssh-ed25519 BBBB vm-self\n"
    removed = drv.sweep(drv._device, set())
    assert removed == []
    assert len(files["auth_keys"].splitlines()) == 2
