"""Non-executable quarantine vault with UUID filenames and integrity checks."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from locked_file_manager.history import record_locked_file_action
from locked_file_manager.safety import (
    compute_sha256_safe,
    is_protected_system_path,
    to_extended_path,
)
from locked_file_manager.vault_crypto import (
    KEY_LEN,
    VAULT_MAGIC,
    hide_dir_if_windows,
    pack_to_vault,
    verify_vault_sha256,
    write_atomic_bytes,
    xor_bytes,
)

_VAULT_LOCK = threading.Lock()


def _index_path(vault_dir: Path) -> Path:
    return vault_dir / "vault_index.json"


def list_vault_items(vault_dir: Path) -> list[dict[str, Any]]:
    """Return quarantined items from vault_index.json."""
    idx = _index_path(vault_dir)
    if not idx.is_file():
        return []
    try:
        data = json.loads(idx.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _save_vault_index(vault_dir: Path, items: list[dict[str, Any]]) -> None:
    raw = json.dumps(items, ensure_ascii=False, indent=2).encode("utf-8")
    write_atomic_bytes(_index_path(vault_dir), raw)


def vault_quarantine_file(
    target: Path,
    vault_dir: Path,
    *,
    unlink_fn: Any,
    app_dir: Path | None = None,
    history_path: Path | None = None,
) -> dict[str, Any]:
    """Quarantine target into non-executable UUID vault and remove original."""
    protected, reason = is_protected_system_path(target, app_dir)
    if protected:
        record_locked_file_action(
            action="quarantine",
            target_path=str(target),
            sha256="",
            status="blocked",
            detail=reason,
            path=history_path,
        )
        return {"status": "blocked", "detail": reason, "sha256": ""}

    ext = to_extended_path(target)
    if not os.path.exists(ext):
        return {"status": "already_absent", "detail": "대상 없음", "sha256": ""}

    orig_sha, hash_err = compute_sha256_safe(target)
    if not orig_sha:
        msg = f"격리 전 읽기/해시 실패: {hash_err}"
        record_locked_file_action(
            action="quarantine",
            target_path=str(target),
            sha256="",
            status="failed",
            detail=msg,
            path=history_path,
        )
        return {"status": "failed", "detail": msg, "sha256": ""}

    vault_dir.mkdir(parents=True, exist_ok=True)
    hide_dir_if_windows(vault_dir)
    vault_id = uuid.uuid4().hex
    vault_file = vault_dir / f"{vault_id}.vault"

    try:
        size_bytes = os.path.getsize(ext)
        packed_sha = pack_to_vault(ext, vault_file)
        verified_sha = verify_vault_sha256(vault_file)
    except (OSError, ValueError) as exc:
        vault_file.unlink(missing_ok=True)
        msg = f"보안 격리 저장 실패: {exc}"
        record_locked_file_action(
            action="quarantine",
            target_path=str(target),
            sha256=orig_sha,
            status="failed",
            detail=msg,
            path=history_path,
        )
        return {"status": "failed", "detail": msg, "sha256": orig_sha}

    if packed_sha != orig_sha or verified_sha != orig_sha:
        vault_file.unlink(missing_ok=True)
        return {
            "status": "failed",
            "detail": "격리본 SHA-256 검증 불일치로 중단됨",
            "sha256": orig_sha,
        }

    err = unlink_fn(ext, clear_readonly=True)
    status = "partial_quarantine" if err else "quarantined"
    detail = (
        f"보안 금고 저장 완료, 원본 삭제 실패(잠금 유지): {err}"
        if err
        else "보안 금고 격리 및 원본 삭제 완료"
    )
    entry = {
        "vault_id": vault_id,
        "vault_file": str(vault_file),
        "original_path": str(target),
        "original_name": target.name,
        "sha256": orig_sha,
        "size_bytes": size_bytes,
        "quarantined_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "status": status,
    }
    with _VAULT_LOCK:
        items = list_vault_items(vault_dir)
        items.insert(0, entry)
        _save_vault_index(vault_dir, items)

    record_locked_file_action(
        action="quarantine",
        target_path=str(target),
        sha256=orig_sha,
        status=status,
        detail=detail,
        quarantine_path=str(vault_file),
        path=history_path,
    )
    return {
        "status": status,
        "detail": detail,
        "sha256": orig_sha,
        "vault_id": vault_id,
        "quarantine_path": str(vault_file),
    }


def restore_from_vault(
    vault_dir: Path,
    vault_id: str,
    *,
    dest_path: Path | None = None,
    history_path: Path | None = None,
) -> dict[str, Any]:
    """Restore a quarantined file after verifying its SHA-256 integrity."""
    with _VAULT_LOCK:
        items = list_vault_items(vault_dir)
        entry = next(
            (it for it in items if it.get("vault_id") == vault_id), None
        )
        if entry is None:
            return {"status": "not_found", "detail": "격리 항목 없음"}

    vault_file = Path(str(entry["vault_file"]))
    if not vault_file.is_file():
        return {"status": "failed", "detail": "격리 금고 파일이 유실되었습니다."}

    target = dest_path or Path(str(entry["original_path"]))
    if target.exists():
        return {
            "status": "target_exists",
            "detail": f"복원 대상 경로에 이미 파일이 존재합니다: {target}",
        }

    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="restore-", dir=target.parent)
    tmp_path = Path(tmp_name)
    try:
        with open(vault_file, "rb") as src, os.fdopen(fd, "wb") as dst:
            if src.read(len(VAULT_MAGIC)) != VAULT_MAGIC:
                raise ValueError("유효하지 않은 금고 헤더")
            key = src.read(KEY_LEN)
            h = hashlib.sha256()
            offset = 0
            while True:
                chunk = src.read(65536)
                if not chunk:
                    break
                plain = xor_bytes(chunk, key, offset)
                h.update(plain)
                dst.write(plain)
                offset += len(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        if h.hexdigest() != entry["sha256"]:
            raise ValueError("복원 SHA-256 무결성 검증 실패")
        os.replace(tmp_path, target)
    except (OSError, ValueError) as exc:
        tmp_path.unlink(missing_ok=True)
        return {"status": "failed", "detail": f"복원 실패: {exc}"}

    vault_file.unlink(missing_ok=True)
    with _VAULT_LOCK:
        kept = [
            it
            for it in list_vault_items(vault_dir)
            if it.get("vault_id") != vault_id
        ]
        _save_vault_index(vault_dir, kept)

    record_locked_file_action(
        action="restore",
        target_path=str(target),
        sha256=str(entry["sha256"]),
        status="restored",
        detail=f"금고({vault_id[:8]})에서 복원 완료",
        path=history_path,
    )
    return {
        "status": "restored",
        "detail": f"복원 완료: {target}",
        "path": str(target),
    }


def purge_from_vault(
    vault_dir: Path,
    vault_id: str,
    *,
    history_path: Path | None = None,
) -> dict[str, Any]:
    """Permanently delete a quarantined vault file and remove from index."""
    with _VAULT_LOCK:
        items = list_vault_items(vault_dir)
        entry = next(
            (it for it in items if it.get("vault_id") == vault_id), None
        )
        if entry is None:
            return {"status": "not_found", "detail": "격리 항목 없음"}
        Path(str(entry["vault_file"])).unlink(missing_ok=True)
        kept = [it for it in items if it.get("vault_id") != vault_id]
        _save_vault_index(vault_dir, kept)

    record_locked_file_action(
        action="purge_vault",
        target_path=str(entry["original_path"]),
        sha256=str(entry["sha256"]),
        status="purged",
        detail=f"금고({vault_id[:8]}) 영구 삭제 완료",
        path=history_path,
    )
    return {"status": "purged", "detail": "격리 보관함에서 영구 삭제되었습니다."}
