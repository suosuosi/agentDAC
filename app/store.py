"""grants.json 持久化：活跃授权状态（原子写 + 崩溃恢复数据源）。"""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path


class GrantExists(Exception):
    pass


class GrantNotFound(Exception):
    pass


class GrantsStore:
    def __init__(self, path: str | Path):
        self._path = Path(path)
        self._lock = threading.Lock()
        self._data: dict = self._load()

    def _load(self) -> dict:
        if self._path.exists():
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            return {"grants": raw.get("grants", {})}
        return {"grants": {}}

    def _save_locked(self) -> None:
        tmp = str(self._path) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self._data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self._path)

    def add(self, record: dict) -> None:
        device = record["device"]
        with self._lock:
            if device in self._data["grants"]:
                raise GrantExists(device)
            self._data["grants"][device] = record
            self._save_locked()

    def get(self, device: str) -> dict | None:
        with self._lock:
            return self._data["grants"].get(device)

    def remove(self, device: str) -> dict:
        with self._lock:
            rec = self._data["grants"].pop(device, None)
            if rec is None:
                raise GrantNotFound(device)
            self._save_locked()
            return rec

    def all(self) -> dict[str, dict]:
        with self._lock:
            return dict(self._data["grants"])
