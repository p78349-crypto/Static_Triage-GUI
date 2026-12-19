"""Resurrection watchlist and duplicate-SHA256 copy scanner."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from locked_file_manager.safety import (
    compute_sha256_safe,
    get_app_root,
    to_extended_path,
)

DEFAULT_WATCH_PATH = get_app_root() / "logs" / "resurrection_watch.json"
_WATCH_LOCK = threading.Lock()
_MAX_WATCH_ITEMS = 200


def _write_atomic(target: Path, payload: bytes) -> None:
    resolved = target.resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="lf-watch-", dir=resolved.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, resolved)
    finally:
        tmp_path.unlink(missing_ok=True)


def load_watch_list(path: Path | None = None) -> list[dict[str, Any]]:
    """Load resurrection watchlist safely."""
    target = path or DEFAULT_WATCH_PATH
    if not target.is_file():
        return []
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def register_watch_target(
    target_path: str,
    sha256: str,
    *,
    reason: str = "",
    path: Path | None = None,
) -> dict[str, Any]:
    """Idempotently register or update a file in the resurrection watchlist."""
    dest = path or DEFAULT_WATCH_PATH
    norm = os.path.abspath(target_path)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    with _WATCH_LOCK:
        items = load_watch_list(dest)
        existing = None
        for item in items:
            it_norm = os.path.abspath(str(item.get("path", ""))).lower()
            if it_norm == norm.lower():
                existing = item
                break
        if existing is not None:
            existing["last_updated"] = now
            if sha256:
                existing["sha256"] = sha256
            if reason:
                existing["reason"] = reason
            entry = existing
        else:
            entry = {
                "path": norm,
                "sha256": sha256,
                "reason": reason,
                "registered_at": now,
                "last_updated": now,
                "resurrection_count": 0,
                "last_resurrected_at": "",
            }
            items.insert(0, entry)
            items = items[:_MAX_WATCH_ITEMS]
        raw = json.dumps(items, ensure_ascii=False, indent=2).encode("utf-8")
        _write_atomic(dest, raw)
    return entry


def remove_watch_target(
    target_path: str, path: Path | None = None
) -> bool:
    """Remove a path from the resurrection watchlist."""
    dest = path or DEFAULT_WATCH_PATH
    norm = os.path.abspath(target_path).lower()
    with _WATCH_LOCK:
        items = load_watch_list(dest)
        kept = [
            it
            for it in items
            if os.path.abspath(str(it.get("path", ""))).lower() != norm
        ]
        if len(kept) == len(items):
            return False
        raw = json.dumps(kept, ensure_ascii=False, indent=2).encode("utf-8")
        _write_atomic(dest, raw)
    return True


def check_resurrections(path: Path | None = None) -> dict[str, Any]:
    """Check if any watched path reappeared on disk."""
    dest = path or DEFAULT_WATCH_PATH
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    resurrected: list[dict[str, Any]] = []

    with _WATCH_LOCK:
        items = load_watch_list(dest)
        changed = False
        for item in items:
            raw_p = str(item.get("path", ""))
            if not raw_p:
                continue
            ext = to_extended_path(Path(raw_p))
            if os.path.exists(ext):
                new_hash, hash_err = compute_sha256_safe(Path(raw_p))
                item["resurrection_count"] = (
                    int(item.get("resurrection_count", 0)) + 1
                )
                item["last_resurrected_at"] = now
                changed = True
                resurrected.append(
                    {
                        "path": raw_p,
                        "original_sha256": item.get("sha256", ""),
                        "current_sha256": new_hash,
                        "hash_error": hash_err,
                        "same_hash": bool(
                            new_hash and new_hash == item.get("sha256")
                        ),
                    }
                )
        if changed:
            raw = json.dumps(items, ensure_ascii=False, indent=2).encode(
                "utf-8"
            )
            _write_atomic(dest, raw)

    return {
        "checked_count": len(items),
        "resurrected": resurrected,
    }


def find_duplicate_hashes(
    sha256: str, search_dir: Path, *, max_files: int = 5000
) -> dict[str, Any]:
    """Scan a user-selected folder/drive for remaining copies by SHA-256."""
    target_hash = sha256.strip().lower()
    if not target_hash:
        return {
            "matches": [],
            "scanned_count": 0,
            "errors": ["유효한 SHA-256 해시가 필요합니다."],
            "truncated": False,
        }
    if not search_dir.is_dir():
        return {
            "matches": [],
            "scanned_count": 0,
            "errors": [f"폴더를 찾을 수 없습니다: {search_dir}"],
            "truncated": False,
        }

    matches: list[str] = []
    errors: list[str] = []
    scanned = 0
    truncated = False

    for root, _dirs, files in os.walk(str(search_dir)):
        for fname in files:
            if scanned >= max_files:
                truncated = True
                break
            fpath = Path(root) / fname
            scanned += 1
            digest, err = compute_sha256_safe(fpath)
            if err:
                errors.append(f"{fpath}: {err}")
                continue
            if digest.lower() == target_hash:
                matches.append(str(fpath))
        if truncated:
            break

    return {
        "matches": matches,
        "scanned_count": scanned,
        "errors": errors,
        "truncated": truncated,
    }
