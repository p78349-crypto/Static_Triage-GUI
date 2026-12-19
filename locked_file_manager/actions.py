"""Safe quarantine, deletion retry, and reboot-delete scheduling."""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import time
from pathlib import Path
from typing import Any

from locked_file_manager.diagnose import is_readonly_file
from locked_file_manager.history import (
    has_pending_reboot_schedule,
    record_locked_file_action,
)
from locked_file_manager.safety import (
    compute_sha256_safe,
    is_protected_system_path,
    to_extended_path,
)
from locked_file_manager.vault import vault_quarantine_file

_MOVEFILE_DELAY_UNTIL_REBOOT = 0x4
_FILE_ATTRIBUTE_READONLY = 0x1


def _clear_readonly_attr(ext_path: str) -> None:
    if os.name == "nt":
        attrs = ctypes.windll.kernel32.GetFileAttributesW(ext_path)
        if attrs != 0xFFFFFFFF and (attrs & _FILE_ATTRIBUTE_READONLY):
            ctypes.windll.kernel32.SetFileAttributesW(
                ext_path, attrs & ~_FILE_ATTRIBUTE_READONLY
            )
    else:
        os.chmod(ext_path, 0o600)


def _unlink_with_retry(ext_path: str, clear_readonly: bool) -> str:
    last_err = ""
    for attempt in range(3):
        try:
            if clear_readonly:
                _clear_readonly_attr(ext_path)
            os.unlink(ext_path)
            if not os.path.exists(ext_path):
                return ""
            last_err = "삭제 호출 후에도 파일이 남아 있습니다."
        except OSError as exc:
            last_err = str(exc)
            if attempt < 2:
                time.sleep(0.15)
    return last_err


def delete_file_safely(
    target: Path,
    *,
    clear_readonly: bool = False,
    app_dir: Path | None = None,
    history_path: Path | None = None,
) -> dict[str, Any]:
    """Safely delete a single file with protected-path guard and audit."""
    protected, reason = is_protected_system_path(target, app_dir)
    if protected:
        record_locked_file_action(
            action="delete",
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

    sha256, _ = compute_sha256_safe(target)
    if is_readonly_file(target) and not clear_readonly:
        msg = "읽기 전용 파일입니다. 속성 해제 허용 후 다시 시도하세요."
        record_locked_file_action(
            action="delete",
            target_path=str(target),
            sha256=sha256,
            status="failed",
            detail=msg,
            path=history_path,
        )
        return {"status": "failed", "detail": msg, "sha256": sha256}

    err = _unlink_with_retry(ext, clear_readonly=clear_readonly)
    if err:
        record_locked_file_action(
            action="delete",
            target_path=str(target),
            sha256=sha256,
            status="failed",
            detail=err,
            path=history_path,
        )
        return {"status": "failed", "detail": err, "sha256": sha256}

    record_locked_file_action(
        action="delete",
        target_path=str(target),
        sha256=sha256,
        status="deleted",
        detail="일반 삭제 완료 (존재 여부 재확인됨)",
        path=history_path,
    )
    return {"status": "deleted", "detail": "삭제 완료", "sha256": sha256}


def quarantine_file(
    target: Path,
    quarantine_dir: Path,
    *,
    app_dir: Path | None = None,
    history_path: Path | None = None,
) -> dict[str, Any]:
    """Quarantine target into the non-executable vault and remove original."""
    return vault_quarantine_file(
        target,
        quarantine_dir,
        unlink_fn=_unlink_with_retry,
        app_dir=app_dir,
        history_path=history_path,
    )


def schedule_delete_on_reboot(
    target: Path,
    *,
    app_dir: Path | None = None,
    history_path: Path | None = None,
) -> dict[str, Any]:
    """Schedule locked file deletion at next Windows reboot via MoveFileExW."""
    protected, reason = is_protected_system_path(target, app_dir)
    if protected:
        record_locked_file_action(
            action="schedule_reboot",
            target_path=str(target),
            sha256="",
            status="blocked",
            detail=reason,
            path=history_path,
        )
        return {"status": "blocked", "detail": reason, "sha256": ""}

    if has_pending_reboot_schedule(str(target), path=history_path):
        return {
            "status": "already_scheduled",
            "detail": "이미 재부팅 후 삭제가 예약된 파일입니다.",
            "sha256": "",
        }

    sha256, _ = compute_sha256_safe(target)
    if os.name != "nt":
        return {
            "status": "failed",
            "detail": "재부팅 삭제 예약은 Windows에서만 지원됩니다.",
            "sha256": sha256,
        }

    ext = to_extended_path(target)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ok = kernel32.MoveFileExW(ext, None, _MOVEFILE_DELAY_UNTIL_REBOOT)
    if not ok:
        err_code = ctypes.get_last_error()
        hint = (
            " (관리자 권한으로 실행해야 예약할 수 있습니다)"
            if err_code == 5
            else ""
        )
        msg = f"MoveFileExW 예약 실패 (Win32 code={err_code}){hint}"
        record_locked_file_action(
            action="schedule_reboot",
            target_path=str(target),
            sha256=sha256,
            status="schedule_failed",
            detail=msg,
            path=history_path,
        )
        return {"status": "schedule_failed", "detail": msg, "sha256": sha256}

    msg = "다음 Windows 재부팅 시 삭제되도록 예약했습니다."
    record_locked_file_action(
        action="schedule_reboot",
        target_path=str(target),
        sha256=sha256,
        status="scheduled_reboot",
        detail=msg,
        path=history_path,
    )
    return {"status": "scheduled_reboot", "detail": msg, "sha256": sha256}
