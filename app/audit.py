"""审计日志：JSONL 按月滚动（audit-YYYY-MM.jsonl）。永不记录 TOTP 码本身。"""
from __future__ import annotations

import datetime as _dt
import json
import os
from pathlib import Path


class AuditLog:
    def __init__(self, data_dir: str | Path):
        self._dir = Path(data_dir)

    def append(self, event: dict) -> None:
        event = dict(event)
        event.setdefault("ts", _dt.datetime.now(_dt.timezone.utc).astimezone().isoformat(timespec="seconds"))
        month = event["ts"][:7]
        path = self._dir / f"audit-{month}.jsonl"
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")

    def tail(self, limit: int = 50) -> list[dict]:
        files = sorted(self._dir.glob("audit-*.jsonl"))
        lines: list[str] = []
        for path in files:
            with open(path, encoding="utf-8") as f:
                lines.extend(f.read().splitlines())
        return [json.loads(x) for x in lines[-limit:] if x.strip()]

    def prune_days(self, keep_days: int) -> int:
        """删除 keep_days 天前的条目（按 ts），返回删除条数。
        文件原子重写（tmp+replace）；解析失败的行保守保留；清空的文件删除。"""
        cutoff = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=keep_days)
        removed = 0
        for path in sorted(self._dir.glob("audit-*.jsonl")):
            kept: list[str] = []
            removed_n = 0
            with open(path, encoding="utf-8") as f:
                for line in f.read().splitlines():
                    if not line.strip():
                        continue
                    try:
                        ts = _dt.datetime.fromisoformat(json.loads(line)["ts"])
                        if ts.tzinfo is None:
                            ts = ts.replace(tzinfo=_dt.timezone.utc)
                        if ts >= cutoff:
                            kept.append(line)
                        else:
                            removed_n += 1
                    except Exception:
                        kept.append(line)   # 保守：解析不动的行不删
            removed += removed_n
            if removed_n:
                if kept:
                    tmp = path.with_suffix(".tmp")
                    tmp.write_text("\n".join(kept) + "\n", encoding="utf-8")
                    os.replace(tmp, path)
                else:
                    path.unlink()
        return removed
