"""Quarantine vault retention expiry helpers (user-confirmed cleanup)."""

from __future__ import annotations

import time
from datetime import datetime
from pathlib import Path
from typing import Any

from locked_file_manager.vault import list_vault_items, purge_from_vault

DEFAULT_RETENTION_DAYS = 30


def find_expired_vault_items(
    items: list[dict[str, Any]],
    *,
    max_age_days: int = DEFAULT_RETENTION_DAYS,
    now_ts: float | None = None,
) -> list[dict[str, Any]]:
    """Return vault items older than max_age_days."""
    now = time.time() if now_ts is None else now_ts
    cutoff = now - (max_age_days * 86400)
    expired: list[dict[str, Any]] = []
    for item in items:
        raw_dt = str(item.get("quarantined_at") or "").strip()
        if not raw_dt:
            continue
        try:
            dt = datetime.strptime(raw_dt, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        if dt.timestamp() <= cutoff:
            expired.append(item)
    return expired


def purge_expired_vault_items(
    vault_dir: Path,
    *,
    max_age_days: int = DEFAULT_RETENTION_DAYS,
    now_ts: float | None = None,
    history_path: Path | None = None,
) -> dict[str, Any]:
    """Purge all vault items older than max_age_days after user approval."""
    items = list_vault_items(vault_dir)
    expired = find_expired_vault_items(
        items, max_age_days=max_age_days, now_ts=now_ts
    )
    purged_count = 0
    for it in expired:
        vid = str(it.get("vault_id") or "")
        if not vid:
            continue
        res = purge_from_vault(vault_dir, vid, history_path=history_path)
        if res.get("status") == "purged":
            purged_count += 1
    return {
        "expired_count": len(expired),
        "purged_count": purged_count,
    }
