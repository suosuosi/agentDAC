import pytest

from app.store import GrantsStore, GrantExists, GrantNotFound


def make_store(tmp_path):
    return GrantsStore(tmp_path / "grants.json")


REC = {"grant_id": "unraid-abc", "device": "unraid", "type": "cert",
       "expires": "2030-01-01T00:00:00+00:00"}


def test_add_get_remove(tmp_path):
    s = make_store(tmp_path)
    s.add(REC)
    assert s.get("unraid") == REC
    removed = s.remove("unraid")
    assert removed == REC
    with pytest.raises(GrantNotFound):
        s.remove("unraid")


def test_duplicate_rejected(tmp_path):
    s = make_store(tmp_path)
    s.add(REC)
    with pytest.raises(GrantExists):
        s.add(dict(REC))


def test_persistence(tmp_path):
    s = make_store(tmp_path)
    s.add(REC)
    s2 = GrantsStore(tmp_path / "grants.json")   # 重新加载
    assert s2.get("unraid") == REC
