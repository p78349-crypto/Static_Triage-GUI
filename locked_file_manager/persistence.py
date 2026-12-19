"""Read-only persistence & cloud-sync reference tracer for recurring files."""

from __future__ import annotations

import csv
import io
import os
import subprocess
from pathlib import Path
from typing import Any

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore[assignment]

_CLOUD_MARKERS = (
    ("onedrive", "OneDrive 동기화 폴더"),
    ("dropbox", "Dropbox 동기화 폴더"),
    ("google drive", "Google Drive 동기화 폴더"),
    ("googledrive", "Google Drive 동기화 폴더"),
    ("iclouddrive", "iCloud Drive 동기화 폴더"),
)


def detect_cloud_sync_path(target: Path) -> str | None:
    """Return cloud sync hint if target resides under a known sync folder."""
    low = os.path.abspath(str(target)).lower()
    for marker, label in _CLOUD_MARKERS:
        if f"\\{marker}\\" in low or f"/{marker}/" in low:
            return label
    return None


def _matches_target(text: str, full_low: str, name_low: str) -> bool:
    low = text.lower()
    if full_low and full_low in low:
        return True
    if name_low and len(name_low) >= 4 and name_low in low:
        return True
    return False


def _scan_registry_run_keys(
    full_low: str, name_low: str
) -> tuple[list[dict[str, str]], list[str]]:
    clues: list[dict[str, str]] = []
    errors: list[str] = []
    if winreg is None:
        return clues, errors

    run_base = r"Software\Microsoft\Windows\CurrentVersion"
    targets = [
        (winreg.HKEY_CURRENT_USER, f"{run_base}\\Run", "HKCU\\...\\Run"),
        (
            winreg.HKEY_CURRENT_USER,
            f"{run_base}\\RunOnce",
            "HKCU\\...\\RunOnce",
        ),
        (winreg.HKEY_LOCAL_MACHINE, f"{run_base}\\Run", "HKLM\\...\\Run"),
        (
            winreg.HKEY_LOCAL_MACHINE,
            f"{run_base}\\RunOnce",
            "HKLM\\...\\RunOnce",
        ),
    ]
    for hive, subkey, label in targets:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                idx = 0
                while True:
                    try:
                        val_name, val_data, _ = winreg.EnumValue(key, idx)
                        idx += 1
                    except OSError:
                        break
                    val_str = str(val_data)
                    if _matches_target(val_str, full_low, name_low):
                        clues.append(
                            {
                                "source": "registry_run",
                                "location": f"{label}\\{val_name}",
                                "detail": val_str[:240],
                            }
                        )
        except FileNotFoundError:
            continue
        except OSError as exc:
            errors.append(f"{label}: {exc}")
    return clues, errors


def _scan_registry_services(
    full_low: str, name_low: str
) -> tuple[list[dict[str, str]], list[str]]:
    clues: list[dict[str, str]] = []
    errors: list[str] = []
    if winreg is None:
        return clues, errors

    svc_root = r"SYSTEM\CurrentControlSet\Services"
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, svc_root, 0, winreg.KEY_READ
        ) as root_key:
            idx = 0
            while True:
                try:
                    svc_name = winreg.EnumKey(root_key, idx)
                    idx += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(
                        root_key, svc_name, 0, winreg.KEY_READ
                    ) as sk:
                        img, _ = winreg.QueryValueEx(sk, "ImagePath")
                        img_str = str(img)
                        if _matches_target(img_str, full_low, name_low):
                            clues.append(
                                {
                                    "source": "windows_service",
                                    "location": (
                                        f"HKLM\\...\\Services\\{svc_name}"
                                    ),
                                    "detail": img_str[:240],
                                }
                            )
                except OSError:
                    continue
    except OSError as exc:
        errors.append(f"Services: {exc}")
    return clues, errors


def _scan_scheduled_tasks(
    full_low: str, name_low: str
) -> tuple[list[dict[str, str]], list[str]]:
    clues: list[dict[str, str]] = []
    errors: list[str] = []
    if os.name != "nt":
        return clues, errors

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            ["schtasks", "/query", "/fo", "CSV", "/v"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            creationflags=creationflags,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        errors.append(f"schtasks: {exc}")
        return clues, errors

    if proc.returncode != 0:
        err = (proc.stderr or "").strip() or f"exit={proc.returncode}"
        errors.append(f"schtasks: {err}")
        return clues, errors

    reader = csv.DictReader(io.StringIO(proc.stdout))
    for row in reader:
        task_name = str(
            row.get("TaskName") or row.get("작업 이름") or ""
        ).strip()
        cmd = str(
            row.get("Task To Run") or row.get("실행할 작업") or ""
        ).strip()
        if cmd and _matches_target(cmd, full_low, name_low):
            clues.append(
                {
                    "source": "scheduled_task",
                    "location": task_name or "(unknown task)",
                    "detail": cmd[:240],
                }
            )
    return clues, errors


def _startup_dirs() -> list[Path]:
    dirs: list[Path] = []
    appdata = os.environ.get("APPDATA")
    if appdata:
        dirs.append(
            Path(appdata)
            / "Microsoft"
            / "Windows"
            / "Start Menu"
            / "Programs"
            / "Startup"
        )
    progdata = os.environ.get("ProgramData")
    if progdata:
        dirs.append(
            Path(progdata)
            / "Microsoft"
            / "Windows"
            / "Start Menu"
            / "Programs"
            / "Startup"
        )
    return dirs


def _scan_startup_folders(
    full_low: str, name_low: str
) -> tuple[list[dict[str, str]], list[str]]:
    clues: list[dict[str, str]] = []
    errors: list[str] = []
    for folder in _startup_dirs():
        if not folder.is_dir():
            continue
        try:
            for item in folder.iterdir():
                item_low = item.name.lower()
                if _matches_target(item_low, full_low, name_low):
                    clues.append(
                        {
                            "source": "startup_folder",
                            "location": str(item),
                            "detail": "시작프로그램 폴더에 동일 이름/참조 존재",
                        }
                    )
        except OSError as exc:
            errors.append(f"{folder}: {exc}")
    return clues, errors


def trace_persistence_references(
    target: Path, sha256: str = ""
) -> dict[str, Any]:
    """Read-only trace for persistence/sync sources referencing target."""
    full_low = os.path.abspath(str(target)).lower()
    name_low = target.name.lower()

    clues: list[dict[str, str]] = []
    errors: list[str] = []

    cloud_hint = detect_cloud_sync_path(target)
    if cloud_hint:
        clues.append(
            {
                "source": "cloud_sync",
                "location": str(target),
                "detail": f"{cloud_hint} — 원격 휴지통/계정에서도 삭제 필요",
            }
        )

    for fn in (
        _scan_registry_run_keys,
        _scan_registry_services,
        _scan_scheduled_tasks,
        _scan_startup_folders,
    ):
        found, errs = fn(full_low, name_low)
        clues.extend(found)
        errors.extend(errs)

    return {
        "target": str(target),
        "sha256": sha256,
        "cloud_sync_hint": cloud_hint,
        "clues": clues,
        "errors": errors,
        "scan_status": "partial" if errors else "complete",
    }
