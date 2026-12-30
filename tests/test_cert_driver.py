import pytest

from app.drivers.cert import CertDriver
from app.config import Device


def make_device():
    return Device(name="unraid", host="192.168.1.10", port=22, user="root",
                  driver="cert", ttl_minutes=15,
                  params={"ca_key": "/data/ca/ca_key", "principals": ["root"]})


@pytest.fixture
def driver(tmp_path, monkeypatch):
    from app.drivers.base import _run
    ca_key = tmp_path / "ca_key"
    _run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(ca_key),
          "-C", "test-ca"])
    d = make_device()
    return CertDriver(d, {"ca_key": str(ca_key), "principals": ["root"]})


def test_grant_produces_key_and_cert(driver):
    cred = driver.grant(make_device(), 15)
    assert cred.type == "cert"
    assert "PRIVATE KEY" in cred.private_key
    assert "cert-v01" in cred.certificate   # OpenSSH 证书头
    assert cred.key_fp
    assert cred.expires


def test_two_grants_are_independent(driver):
    c1 = driver.grant(make_device(), 15)
    c2 = driver.grant(make_device(), 15)
    assert c1.private_key != c2.private_key
    assert c1.grant_id != c2.grant_id


def test_revoke_is_noop(driver):
    cred = driver.grant(make_device(), 15)
    driver.revoke(make_device(), {"grant_id": cred.grant_id})  # 不应抛错
    assert driver.sweep(make_device(), set()) == []
