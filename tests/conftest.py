import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


@pytest.fixture(autouse=True)
def _isolated_keys_dir(tmp_path, monkeypatch):
    """每个测试独立的密钥目录，绝不触碰真实 /keys。"""
    monkeypatch.setenv("AGENTDAC_KEYS_DIR", str(tmp_path / "keys"))
    monkeypatch.setenv("AGENTDAC_PUB_DIR", str(tmp_path / "pub"))
    monkeypatch.setenv("AGENTDAC_SEED_WAIT", "0")
    monkeypatch.setenv("HOSTNAME", "test-container-id")
