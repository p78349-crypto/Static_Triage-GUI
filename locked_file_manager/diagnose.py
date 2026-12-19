"""Locked file diagnostics using Windows Restart Manager and file checks."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
from pathlib import Path
from typing import Any

from locked_file_manager.safety import (
    compute_sha256_safe,
    has_abnormal_filename,
    is_protected_system_path,
    resolve_real_path,
    to_extended_path,
)

_FILE_ATTRIBUTE_READONLY = 0x1
_INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
_ERROR_MORE_DATA = 234

_COMMON_LOCKER_HINTS = {
    "explorer.exe": "Windows 탐색기 미리보기/썸네일 점유 가능",
    "searchindexer.exe": "Windows 검색 색인 서비스 점유 가능",
    "onedrive.exe": "OneDrive 클라우드 동기화 점유 가능",
    "dropbox.exe": "Dropbox 동기화 점유 가능",
}


class _RM_UNIQUE_PROCESS(ctypes.Structure):
    _fields_ = [
        ("dwProcessId", wt.DWORD),
        ("ProcessStartTime", wt.FILETIME),
    ]


class _RM_PROCESS_INFO(ctypes.Structure):
    _fields_ = [
        ("Process", _RM_UNIQUE_PROCESS),
        ("strAppName", wt.WCHAR * 256),
        ("strServiceShortName", wt.WCHAR * 64),
        ("ApplicationType", wt.DWORD),
        ("AppStatus", wt.ULONG),
        ("TSSessionId", wt.DWORD),
        ("bRestartable", wt.BOOL),
    ]


def query_locking_processes(target: Path) -> tuple[list[dict[str, Any]], str]:
    """Query processes locking target via Windows Restart Manager API."""
    if os.name != "nt":
        return [], ""
    try:
        rstrtmgr = ctypes.WinDLL("rstrtmgr")
    except OSError as exc:
        return [], f"Restart Manager 로드 실패: {exc}"

    session_handle = wt.DWORD(0)
    session_key = ctypes.create_unicode_buffer(64)
    res = rstrtmgr.RmStartSession(
        ctypes.byref(session_handle), 0, session_key
    )
    if res != 0:
        return [], f"RmStartSession 실패 (code={res})"

    try:
        ext = to_extended_path(target)
        files = (wt.LPCWSTR * 1)(ext)
        res = rstrtmgr.RmRegisterResources(
            session_handle, 1, files, 0, None, 0, None
        )
        if res != 0:
            return [], f"RmRegisterResources 실패 (code={res})"

        needed = wt.UINT(0)
        count = wt.UINT(0)
        reasons = wt.DWORD(0)
        res = rstrtmgr.RmGetList(
            session_handle,
            ctypes.byref(needed),
            ctypes.byref(count),
            None,
            ctypes.byref(reasons),
        )
        if res == 0:
            return [], ""
        if res != _ERROR_MORE_DATA or needed.value == 0:
            return [], f"RmGetList 실패 (code={res})"

        buf = (_RM_PROCESS_INFO * needed.value)()
        count.value = needed.value
        res = rstrtmgr.RmGetList(
            session_handle,
            ctypes.byref(needed),
            ctypes.byref(count),
            buf,
            ctypes.byref(reasons),
        )
        if res != 0:
            return [], f"RmGetList 조회 실패 (code={res})"

        procs: list[dict[str, Any]] = []
        for idx in range(count.value):
            info = buf[idx]
            name = info.strAppName.strip() or "(unknown)"
            hint = _COMMON_LOCKER_HINTS.get(name.lower(), "")
            procs.append(
                {
                    "pid": int(info.Process.dwProcessId),
                    "app_name": name,
                    "service": info.strServiceShortName.strip(),
                    "hint": hint,
                }
            )
        return procs, ""
    finally:
        rstrtmgr.RmEndSession(session_handle)


def is_readonly_file(target: Path) -> bool:
    """Return True if target has FILE_ATTRIBUTE_READONLY set."""
    ext = to_extended_path(target)
    if os.name == "nt":
        attrs = ctypes.windll.kernel32.GetFileAttributesW(ext)
        if attrs != _INVALID_FILE_ATTRIBUTES:
            return bool(attrs & _FILE_ATTRIBUTE_READONLY)
    try:
        return not os.access(ext, os.W_OK)
    except OSError:
        return False


def read_zone_identifier(target: Path) -> dict[str, str]:
    """Read NTFS Zone.Identifier ADS if present."""
    if os.name != "nt":
        return {}
    ads_path = to_extended_path(target) + ":Zone.Identifier"
    try:
        with open(ads_path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read(2048)
    except OSError:
        return {}
    info: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            info[k.strip()] = v.strip()
    return info


def diagnose_locked_file(
    target: Path, app_dir: Path | None = None
) -> dict[str, Any]:
    """Diagnose why a file may fail to delete and suggest safe actions."""
    ext = to_extended_path(target)
    real_path = resolve_real_path(target)
    protected, prot_reason = is_protected_system_path(target, app_dir)
    exists = os.path.exists(ext)

    causes: list[str] = []
    if protected:
        causes.append(f"시스템 보호 파일/경로: {prot_reason}")
    if not exists:
        return {
            "exists": False,
            "path": str(target),
            "real_path": str(real_path),
            "protected": protected,
            "causes": causes or ["대상이 존재하지 않습니다."],
            "locking_processes": [],
            "sha256": "",
            "size_bytes": 0,
            "readonly": False,
            "abnormal_name": has_abnormal_filename(target),
            "zone_info": {},
            "recommended": "none",
        }

    try:
        size_bytes = os.path.getsize(ext)
    except OSError:
        size_bytes = 0

    sha256, hash_err = compute_sha256_safe(target)
    if hash_err:
        causes.append(f"읽기/해시 계산 제한 ({hash_err})")

    readonly = is_readonly_file(target)
    if readonly:
        causes.append("읽기 전용 속성(Read-Only) 설정됨")

    abnormal = has_abnormal_filename(target)
    if abnormal:
        causes.append(f"특수/긴 경로 파일명: {', '.join(abnormal)}")

    procs, rm_err = query_locking_processes(target)
    if procs:
        names = ", ".join(f"{p['app_name']}(PID {p['pid']})" for p in procs)
        causes.append(f"다른 프로그램이 사용 중: {names}")
    elif rm_err:
        causes.append(f"점유 프로세스 조회 참고: {rm_err}")

    zone_info = read_zone_identifier(target)
    if not causes:
        causes.append("특이 잠금 없음 (일반 삭제 또는 격리 시도 가능)")

    if protected:
        recommended = "blocked"
    elif procs:
        recommended = "quarantine_or_reboot"
    elif readonly or abnormal:
        recommended = "quarantine_or_safe_delete"
    else:
        recommended = "quarantine_first"

    return {
        "exists": True,
        "path": str(target),
        "real_path": str(real_path),
        "protected": protected,
        "causes": causes,
        "locking_processes": procs,
        "sha256": sha256,
        "size_bytes": size_bytes,
        "readonly": readonly,
        "abnormal_name": abnormal,
        "zone_info": zone_info,
        "recommended": recommended,
    }
