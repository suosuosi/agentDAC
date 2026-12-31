"""私钥区落盘加密测试（v3.2 AGENTDAC_SECRETS_PASSPHRASE）：
读写助手往返 / 启动迁移 / fail-closed / 非秘密标记 / paramiko 内存加载 / 应用级闭环。"""
import json

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.secrets_io import (SecretsCryptoError, ensure_zone_crypto, is_secret_file,
                            read_secret_text, with_plaintext, write_secret,
                            write_secret_text)
from app.security import is_encrypted

PW = "test-pass-1234"


@pytest.fixture
def keys_dir(tmp_path, monkeypatch):
    d = tmp_path / "keys"          # conftest 已把 AGENTDAC_KEYS_DIR 指到这里
    d.mkdir()
    return d


def test_write_read_roundtrip_encrypted(keys_dir, monkeypatch):
    monkeypatch.setenv("AGENTDAC_SECRETS_PASSPHRASE", PW)
    p = keys_dir / "devices" / "nas" / "broker_key"
    write_secret(p, b"-----BEGIN PRIVATE KEY-----\nabc\n")
    assert is_encrypted(p.read_bytes()), "设了口令：秘密文件必须密文落盘"
    assert read_secret_text(p).startswith("-----BEGIN")


def test_plaintext_when_no_passphrase(keys_dir, monkeypatch):
    monkeypatch.delenv("AGENTDAC_SECRETS_PASSPHRASE", raising=False)
    p = keys_dir / "totp.secret"
    write_secret_text(p, "SEED\n")
    assert p.read_text() == "SEED\n"
    assert read_secret_text(p) == "SEED\n"


def test_non_secret_markers_stay_plaintext(keys_dir, monkeypatch):
    monkeypatch.setenv("AGENTDAC_SECRETS_PASSPHRASE", PW)
    marker = keys_dir / "totp.confirmed"
    marker.write_text("20260101")
    assert not is_encrypted(marker.read_bytes())
    assert not is_secret_file(marker)


def test_encrypted_zone_without_passphrase_fails_closed(keys_dir, monkeypatch):
    monkeypatch.setenv("AGENTDAC_SECRETS_PASSPHRASE", PW)
    write_secret_text(keys_dir / "totp.secret", "SEED\n")
    monkeypatch.delenv("AGENTDAC_SECRETS_PASSPHRASE", raising=False)
    with pytest.raises(SecretsCryptoError, match="AGENTDAC_SECRETS_PASSPHRASE"):
        read_secret_text(keys_dir / "totp.secret")
    with pytest.raises(SecretsCryptoError):
        ensure_zone_crypto(keys_dir)


def test_wrong_passphrase_fails_fast(keys_dir, monkeypatch):
    monkeypatch.setenv("AGENTDAC_SECRETS_PASSPHRASE", PW)
    write_secret_text(keys_dir / "totp.secret", "SEED\n")
    monkeypatch.setenv("AGENTDAC_SECRETS_PASSPHRASE", "wrong-pass-999")
    with pytest.raises(SecretsCryptoError, match="口令不匹配"):
        read_secret_text(keys_dir / "totp.secret")
    with pytest.raises(SecretsCryptoError):
        ensure_zone_crypto(keys_dir)


def test_migration_plaintext_zone_then_reopen(keys_dir, monkeypatch):
    """启动迁移：明文区 + 口令 → 就地全区密文化；重启（重新 ensure）直接可用。"""
    monkeypatch.delenv("AGENTDAC_SECRETS_PASSPHRASE", raising=False)
    (keys_dir / "devices" / "nas").mkdir(parents=True)
    (keys_dir / "devices" / "nas" / "broker_key").write_bytes(b"KEY1")
    (keys_dir / "totp.secret").write_text("SEED\n")
    (keys_dir / ".seed-consumed").write_text("x")      # 非秘密标记
    monkeypatch.setenv("AGENTDAC_SECRETS_PASSPHRASE", PW)
    assert ensure_zone_crypto(keys_dir) == "encrypted"
    assert is_encrypted((keys_dir / "totp.secret").read_bytes())
    assert not is_encrypted((keys_dir / ".seed-consumed").read_bytes())
    assert read_secret_text(keys_dir / "devices" / "nas" / "broker_key") == "KEY1"
    assert ensure_zone_crypto(keys_dir) == "encrypted"   # 重启幂等（验证可解）


def test_with_plaintext_yields_readable_copy(keys_dir, monkeypatch):
    monkeypatch.setenv("AGENTDAC_SECRETS_PASSPHRASE", PW)
    p = keys_dir / "devices" / "nas" / "broker_key"
    write_secret(p, b"KEYBODY")
    with with_plaintext(p) as plain:
        assert plain.read_bytes() == b"KEYBODY"
        assert str(plain) != str(p)
    assert not plain.exists(), "临时明文副本用毕必须删除"


def test_load_pkey_roundtrip():
    """paramiko 内存加载：ssh-keygen 生成的 ed25519 私钥可解析为 PKey。"""
    import paramiko
    from app.drivers.base import generate_ed25519_keypair, load_pkey
    priv, pub_line, fp = generate_ed25519_keypair("agentdac-test")
    key = load_pkey(priv)
    assert isinstance(key, paramiko.PKey)
    with pytest.raises(Exception):
        load_pkey("not a key")


def _write_cfg(tmp_path, totp=True):
    import hashlib
    data = tmp_path / "data"
    data.mkdir(exist_ok=True)
    config = {
        "listen": "0.0.0.0:8929",
        "clients": [{"name": "a", "token_sha256": hashlib.sha256(b"t").hexdigest(),
                     "devices": ["*"], "allowed_ops": ["*"], "enabled": True}],
        "ops": [],
        "devices": [],
    }
    (data / "config.json").write_text(json.dumps(config), encoding="utf-8")
    (data / "totp.secret").write_text("JBSWY3DPEHPK3PXP\n", encoding="utf-8")  # v2 布局
    return data


def test_app_level_zone_encrypted_and_totp_still_works(tmp_path, monkeypatch):
    """应用级闭环：v2 布局种子经迁移进私钥区 → 设口令全区密文化 → TOTP 流程照常。"""
    import pyotp
    monkeypatch.setenv("AGENTDAC_SECRETS_PASSPHRASE", PW)
    data = _write_cfg(tmp_path)
    app = create_app(str(data), enable_reaper=False)
    c = TestClient(app)
    keys = tmp_path / "keys"
    assert is_encrypted((keys / "totp.secret").read_bytes()), "迁移后私钥区应密文落盘"
    # TOTP 全流程（登录校验用同一验证器）不受落盘加密影响
    verifier = app.state.broker.verifier
    assert verifier is not None
    code = pyotp.TOTP("JBSWY3DPEHPK3PXP").now()
    verifier.verify(code)


def test_app_level_encrypted_zone_without_passphrase_refuses_start(tmp_path, monkeypatch):
    """fail-closed：区已密文 + 未设口令 → 启动即拒（不留半个起不来的容器）。"""
    monkeypatch.setenv("AGENTDAC_SECRETS_PASSPHRASE", PW)
    data = _write_cfg(tmp_path)
    create_app(str(data), enable_reaper=False)      # 首启：迁移加密
    monkeypatch.delenv("AGENTDAC_SECRETS_PASSPHRASE", raising=False)
    with pytest.raises(SecretsCryptoError):
        create_app(str(data), enable_reaper=False)  # 二启：拒启
