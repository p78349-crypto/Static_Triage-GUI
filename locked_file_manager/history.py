"""Persistent history for locked file diagnostics, quarantine, and delete."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from locked_file_manager.safety import get_app_root

DEFAULT_HISTORY_PATH = get_app_root() / "logs" / "locked_file_history.json"
_HISTORY_LOCK = threading.Lock()
_MAX_ENTRIES = 200


def _write_atomic(target: Path, payload: bytes) -> None:
    resolved = target.resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="lf-hist-", dir=resolved.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, resolved)
    finally:
        tmp_path.unlink(missing_ok=True)


def load_locked_file_history(
    path: Path | None = None,
) -> list[dict[str, Any]]:
    """Load locked-file operation history safely."""
    target = path or DEFAULT_HISTORY_PATH
    if not target.is_file():
        return []
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def record_locked_file_action(
    *,
    action: str,
    target_path: str,
    sha256: str,
    status: str,
    detail: str = "",
    quarantine_path: str = "",
    path: Path | None = None,
) -> dict[str, Any]:
    """Append a locked-file action entry atomically."""
    dest = path or DEFAULT_HISTORY_PATH
    entry = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "action": action,
        "path": target_path,
        "sha256": sha256,
        "status": status,
        "detail": detail,
        "quarantine_path": quarantine_path,
    }
    with _HISTORY_LOCK:
        items = load_locked_file_history(dest)
        items.insert(0, entry)
        items = items[:_MAX_ENTRIES]
        raw = json.dumps(items, ensure_ascii=False, indent=2).encode("utf-8")
        _write_atomic(dest, raw)
    return entry


def has_pending_reboot_schedule(
    target_path: str, path: Path | None = None
) -> bool:
    """Return True if target_path already has a recorded reboot schedule."""
    norm = os.path.abspath(target_path).lower()
    for item in load_locked_file_history(path):
        if item.get("action") != "schedule_reboot":
            continue
        if item.get("status") != "scheduled_reboot":
            continue
        if os.path.abspath(str(item.get("path", ""))).lower() == norm:
            return True
    return False
