"""Path safety checks, extended-length path helpers, and SHA-256 hashing."""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path


def get_app_root() -> Path:
    """Return persistent app root directory (supports PyInstaller frozen)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent

_RESERVED_DEVICE_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_PROTECTED_FILENAMES = frozenset(
    {
        "pagefile.sys",
        "hiberfil.sys",
        "swapfile.sys",
        "ntldr",
        "bootmgr",
    }
)


def to_extended_path(target: Path) -> str:
    """Convert a Windows path to \\\\?\\ extended-length format."""
    raw = os.path.abspath(str(target))
    if raw.startswith("\\\\?\\"):
        return raw
    if raw.startswith("\\\\"):
        return "\\\\?\\UNC\\" + raw[2:]
    return "\\\\?\\" + raw


def resolve_real_path(target: Path) -> Path:
    """Resolve symlinks/junctions safely without requiring existence."""
    raw = str(target)
    if raw.startswith("\\\\?\\"):
        raw = raw[4:]
    return Path(os.path.realpath(os.path.abspath(raw)))


def has_abnormal_filename(target: Path) -> list[str]:
    """Detect reserved names, trailing spaces/dots, or MAX_PATH issues."""
    issues: list[str] = []
    name = target.name
    if not name:
        return issues
    stem = name.split(".", 1)[0].upper()
    if stem in _RESERVED_DEVICE_NAMES:
        issues.append(f"reserved_name:{stem}")
    if name.endswith(" ") or name.endswith("."):
        issues.append("trailing_space_or_dot")
    if len(os.path.abspath(str(target))) >= 260:
        issues.append("long_path_over_260")
    return issues


def _protected_roots(app_dir: Path | None = None) -> list[Path]:
    roots: list[Path] = []
    win_dir = os.environ.get("SystemRoot") or os.environ.get("WINDIR")
    if win_dir:
        w = resolve_real_path(Path(win_dir))
        roots.extend([w, w / "System32", w / "SysWOW64", w / "WinSxS"])
    for env_key in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        val = os.environ.get(env_key)
        if val:
            roots.append(resolve_real_path(Path(val)))
    prog_data = os.environ.get("ProgramData")
    if prog_data:
        roots.append(resolve_real_path(Path(prog_data)) / "Microsoft")
    sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
    roots.append(resolve_real_path(Path(sys_drive) / "$Recycle.Bin"))
    roots.append(resolve_real_path(Path(sys_drive) / "Boot"))
    if app_dir is not None:
        roots.append(resolve_real_path(app_dir))
    return roots


def is_protected_system_path(
    target: Path, app_dir: Path | None = None
) -> tuple[bool, str]:
    """Block deletion of OS-critical paths, drive roots, or app files."""
    resolved = resolve_real_path(target)
    if resolved.parent == resolved:
        return True, "드라이브 루트 경로는 차단됩니다."
    if resolved.name.lower() in _PROTECTED_FILENAMES:
        return True, f"시스템 보호 파일({resolved.name})은 차단됩니다."

    res_low = str(resolved).lower()
    for root in _protected_roots(app_dir):
        root_low = str(root).lower().rstrip("\\")
        if res_low == root_low or res_low.startswith(root_low + "\\"):
            return True, f"시스템/앱 보호 경로({root}) 내부 파일은 차단됩니다."
    return False, ""


def compute_sha256_safe(target: Path) -> tuple[str, str]:
    """Compute SHA-256 using extended path; return (hex_digest, error)."""
    ext = to_extended_path(target)
    h = hashlib.sha256()
    try:
        with open(ext, "rb") as handle:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest(), ""
    except OSError as exc:
        return "", str(exc)
