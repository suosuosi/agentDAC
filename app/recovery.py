"""启动恢复与 TTL 回收：sweep（清理设备残留）+ revoke_expired（到期回收）。"""
from __future__ import annotations

import asyncio
import datetime as _dt

from .audit import AuditLog


def _parse_expires(iso: str) -> _dt.datetime:
    dt = _dt.datetime.fromisoformat(iso)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    return dt


def _is_expired(rec: dict, now: _dt.datetime | None = None) -> bool:
    now = now or _dt.datetime.now(_dt.timezone.utc)
    try:
        return _parse_expires(rec["expires"]) <= now
    except (KeyError, ValueError):
        return True  # 无法解析视为过期（fail-closed）


def sweep_devices(cfg, drivers: dict, store, audit: AuditLog) -> dict[str, list[str]]:
    """按设备清理非活跃授权的残留（临时公钥行/临时账号）。返回 {device: removed}。"""
    result: dict[str, list[str]] = {}
    active_pubkey: dict[str, set[str]] = {}
    active_users: dict[str, set[str]] = {}
    for device, rec in store.all().items():
        if rec.get("pubkey_line"):
            active_pubkey.setdefault(device, set()).add(rec["pubkey_line"])
        if rec.get("temp_user"):
            active_users.setdefault(device, set()).add(rec["temp_user"])

    for name, device in cfg.devices.items():
        if not getattr(device, "enabled", True):
            continue  # 禁用设备不主动探测
        drv = drivers.get(name)
        if drv is None or not hasattr(drv, "sweep"):
            continue  # cert/ssh-exec 驱动零残留，无需 sweep
        try:
            removed = drv.sweep(device,
                                active_pubkey.get(name, set()) | active_users.get(name, set()))
        except Exception as e:
            # 设备未 enroll（broker 凭据未装）等场景：跳过，不阻塞启动
            audit.append({"event": "sweep_failed", "device": name,
                          "error": str(e)[:200]})
            continue
        if removed:
            result[name] = removed
            for item in removed:
                audit.append({"event": "startup_recovery", "device": name,
                              "cleaned": item if isinstance(item, str) else str(item)})
    return result


def revoke_expired(cfg, drivers: dict, store, audit: AuditLog) -> list[str]:
    """回收所有过期授权。返回已回收的设备名。"""
    revoked: list[str] = []
    for device, rec in store.all().items():
        if not _is_expired(rec):
            continue
        dev = cfg.device(device)
        drv = drivers.get(device)
        if dev is None or drv is None:
            continue
        try:
            drv.revoke(dev, rec)
        except Exception as e:  # 失败下次再试（记录审计，保留授权记录）
            audit.append({"event": "revoke_failed", "device": device,
                          "error": str(e)[:200]})
            continue
        store.remove(device)
        audit.append({"event": "revoke", "device": device,
                      "reason": "ttl_expired", "grant_id": rec.get("grant_id")})
        revoked.append(device)
    return revoked


async def startup_recovery(cfg, drivers: dict, store, audit: AuditLog) -> None:
    await asyncio.to_thread(revoke_expired, cfg, drivers, store, audit)
    await asyncio.to_thread(sweep_devices, cfg, drivers, store, audit)


async def reaper_loop(cfg, drivers: dict, store, audit: AuditLog, interval: int = 30) -> None:
    """后台回收循环：每 30 秒扫描过期授权。"""
    while True:
        await asyncio.sleep(interval)
        try:
            await asyncio.to_thread(revoke_expired, cfg, drivers, store, audit)
        except Exception:
            # 单轮失败不影响循环；审计尽力而为
            try:
                audit.append({"event": "reaper_error"})
            except Exception:
                pass
