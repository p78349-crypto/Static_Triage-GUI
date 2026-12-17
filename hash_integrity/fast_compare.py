"""Fast comparison helpers; reused hashes do not verify current contents."""

import os
from pathlib import Path
from typing import Any


def validate_fast_target(target: Path, baseline: dict[str, Any]) -> None:
    baseline_root = baseline.get("root")
    if not isinstance(baseline_root, str) or not baseline_root:
        raise ValueError(
            "Fast comparison requires the original baseline target path."
        )
    target_path = os.path.normcase(str(target.expanduser().resolve()))
    original_path = os.path.normcase(
        str(Path(baseline_root).expanduser().resolve())
    )
    if target_path != original_path:
        raise ValueError(
            "Fast comparison requires the original baseline target; "
            "use full comparison for another path."
        )


def reuse_baseline_entry(
    path: Path,
    cached: dict[str, Any] | None,
) -> dict[str, Any] | None:
    sha512 = cached.get("sha512") if cached else None
    if not (
        cached
        and cached.get("mtime_ns") is not None
        and isinstance(sha512, str)
        and len(sha512) == 128
        and all(char in "0123456789abcdef" for char in sha512.lower())
    ):
        return None
    file_stat = path.stat()
    if (file_stat.st_size, file_stat.st_mtime_ns) != (
        cached["size_bytes"],
        cached["mtime_ns"],
    ):
        return None
    return {
        "sha256": cached["sha256"],
        "sha512": sha512,
        "size_bytes": file_stat.st_size,
        "mtime_ns": file_stat.st_mtime_ns,
        "hash_source": "baseline",
    }


def mark_fast_result(
    result: dict[str, Any],
    current_files: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    reused = sorted(
        path
        for path, entry in current_files.items()
        if entry.get("hash_source") == "baseline"
    )
    reused_set = set(reused)
    result["unchanged_files"] = [
        path
        for path in result["unchanged_files"]
        if path not in reused_set
    ]
    result["unchanged_count"] = len(result["unchanged_files"])
    result["comparison_mode"] = "fast"
    result["reused_files"] = reused
    result["reused_count"] = len(reused)
    result["hashed_count"] = len(current_files) - len(reused)
    result["verification_warning"] = (
        "Files with hash_source=baseline were not rehashed; "
        "matching size and mtime do not verify file contents. "
        "Run a full comparison for integrity verification."
    )
    return result
