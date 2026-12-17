"""Markdown rendering for integrity comparison reports."""

from pathlib import Path
from typing import Any


def comparison_markdown(report: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    if report.get("comparison_mode") == "fast":
        lines.extend([
            "**Fast comparison — not a full integrity verification.**",
            f"Hashed: {report.get('hashed_count', 0)}; "
            f"reused without hashing: {report.get('reused_count', 0)}.",
            "Matching size and modification time do not prove "
            "file contents are unchanged.",
            "",
        ])
    lines.extend([
        f"- **Root**: `{report.get('root')}`",
        f"- **Baseline**: `{report.get('baseline_file')}`",
        f"- **Algorithm**: {report.get('algorithm', 'SHA-256')}",
        (
            f"- **Scanned**: {report.get('scanned_count', 0)} "
            f"(Modified: {len(report.get('modified', []))}, "
            f"Added: {len(report.get('added', []))}, "
            f"Removed: {len(report.get('removed', []))})"
        ),
        "\n## Differences\n",
        "| Status | Path | Size (bytes) | Modified (mtime_ns) | "
        "SHA-256 | SHA-512 | Details |",
        "|---|---|---:|---:|---|---|---|",
    ])
    for key, status, detail in (
        ("added_details", "Added", "New file"),
        ("removed_details", "Deleted", "Removed file"),
    ):
        for item in report.get(key, []):
            lines.append(
                f"| {status} | `{item['rel_path']}` | "
                f"{item.get('size_bytes', '')} | "
                f"{item.get('mtime_ns', '')} | `{item.get('sha256', '')}` | "
                f"`{item.get('sha512', '')}` | {detail} |"
            )
    for entry in report.get("modified", []):
        display_path = _display_path(report, entry["rel_path"])
        detail = (
            "Metadata changed; content hash matches"
            if entry.get("change_type") == "metadata"
            else f"Content hash changed from {entry['baseline_sha256']}"
        )
        lines.append(
            f"| Modified | `{display_path}` | "
            f"{entry.get('current_size_bytes', '')} | "
            f"{entry.get('current_mtime_ns', '')} | "
            f"`{entry['current_sha256']}` | "
            f"`{entry.get('current_sha512') or ''}` | {detail} |"
        )
    for key, status, detail in (
        ("unchanged_files", "Same", "Match"),
        (
            "reused_files",
            "Unverified",
            "Baseline hashes reused; not rehashed",
        ),
    ):
        for rel_path in report.get(key, []):
            item = report.get("files", {}).get(rel_path, {})
            display_path = _display_path(report, rel_path)
            lines.append(
                f"| {status} | `{display_path}` | "
                f"{item.get('size_bytes', '')} | "
                f"{item.get('mtime_ns', '')} | `{item.get('sha256', '')}` | "
                f"`{item.get('sha512', '')}` | {detail} |"
            )
    if report.get("comparison_mode") != "fast" and not any(
        report.get(key) for key in ("added", "removed", "modified")
    ):
        lines.append(
            "| Same | — | — | — | — | — | All files match the saved baseline |"
        )
    filters = report.get("filters")
    if filters is not None:
        gitignore = "on" if filters["respect_gitignore"] else "off"
        source = "on" if filters["source_only"] else "off"
        lines.append(
            f"\n- **Saved folder filters**: .gitignore={gitignore}, "
            f"source/settings only={source}"
        )
    return lines


def _display_path(report: dict[str, Any], rel_path: str) -> str:
    if rel_path == ".":
        return Path(str(report.get("root", ""))).name
    return rel_path
