"""Stage status classification, unsupported format detection, and formatting."""

from __future__ import annotations

import json
from typing import Any

NON_BINARY_EXTENSIONS = frozenset(
    {
        ".txt",
        ".md",
        ".rst",
        ".csv",
        ".tsv",
        ".log",
        ".ini",
        ".cfg",
        ".conf",
        ".toml",
        ".yaml",
        ".yml",
        ".json",
        ".xml",
        ".html",
        ".htm",
        ".css",
        ".sql",
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".ico",
        ".svg",
        ".webp",
        ".mp3",
        ".mp4",
        ".wav",
        ".avi",
        ".mkv",
        ".zip",
        ".7z",
        ".rar",
        ".tar",
        ".gz",
        ".xz",
        ".bz2",
        ".jar",
        ".whl",
        ".db",
        ".sqlite",
        ".sqlite3",
        ".pem",
        ".crt",
        ".key",
        ".pub",
        ".serial",
        ".sln",
        ".csproj",
        ".gitignore",
        ".env",
        ".license",
    }
)

_UNSUPPORTED_FORMAT_MARKERS = (
    "unsupported file format",
    "file format not supported",
    "unsupported format",
    "unknown file format",
    "invalid file format",
    "failed to detect file format",
    "does not appear to be a valid",
    "not a valid pe",
    "not a valid elf",
    "not a pe",
    "not an elf",
    "invalid pe",
    "invalid elf",
    "peformaterror",
    "dos header magic",
    "unsupported architecture",
)

_REAL_ERROR_EXCLUSIONS = (
    "permission denied",
    "no such file",
    "unrecognized arguments",
    "invalid choice",
    "out of memory",
)


def is_unsupported_extension(
    suffix: str, non_pe_extensions: set[str] | frozenset[str]
) -> bool:
    """Return True if file extension is known to be unsupported by PE tools."""
    ext = suffix.lower()
    return ext in non_pe_extensions or ext in NON_BINARY_EXTENSIONS


def is_unsupported_format_output(
    tool_name: str, stderr: str, stdout: str = ""
) -> bool:
    """Distinguish unsupported file format errors from real execution errors."""
    if tool_name not in {"capa", "floss"}:
        return False
    combined = f"{stderr}\n{stdout}".lower()
    if not combined.strip():
        return False
    if any(excl in combined for excl in _REAL_ERROR_EXCLUSIONS):
        return False
    if any(marker in combined for marker in _UNSUPPORTED_FORMAT_MARKERS):
        return True
    if "cannot analyze" in combined and "format" in combined:
        return True
    if "vivisect" in combined and "unsupported" in combined:
        return True
    return False


def classify_stage_display_status(raw_status: str) -> str:
    """Map raw stage status to one of 4 canonical display categories."""
    if raw_status == "ok":
        return "ok"
    if raw_status == "not_applicable":
        return "not_applicable"
    if raw_status in {"error", "timeout"}:
        return "error"
    return "skipped"


def format_stage_status_badge(raw_status: str, *, lang: str = "ko") -> str:
    """Return icon + human-readable status label for a pipeline stage."""
    is_ko = lang == "ko"
    category = classify_stage_display_status(raw_status)
    if category == "ok":
        return "✅ 검사 성공" if is_ko else "✅ Passed"
    if category == "not_applicable":
        return "⚪ 해당 없음" if is_ko else "⚪ N/A"
    if category == "error":
        if raw_status == "timeout":
            return "🔴 검사 오류 (시간 초과)" if is_ko else "🔴 Error (timeout)"
        return "🔴 검사 오류" if is_ko else "🔴 Error"
    if raw_status == "limited":
        return "🟡 검사 생략 (크기 제한)" if is_ko else "🟡 Skipped (size limit)"
    if raw_status == "not_configured":
        return "🟡 검사 생략 (미설정)" if is_ko else "🟡 Skipped (not configured)"
    if raw_status == "cancelled":
        return "🟡 검사 생략 (취소됨)" if is_ko else "🟡 Skipped (cancelled)"
    return "🟡 검사 생략" if is_ko else "🟡 Skipped"


def count_stage_display_statuses(
    stages: list[dict[str, Any]],
) -> dict[str, int]:
    """Count stages across the 4 canonical display categories."""
    counts = {
        "ok": 0,
        "not_applicable": 0,
        "skipped": 0,
        "error": 0,
        "total": len(stages),
    }
    for stage in stages:
        cat = classify_stage_display_status(str(stage.get("status", "")))
        counts[cat] += 1
    return counts


def format_pipeline_status_line(
    stages: list[dict[str, Any]],
    elapsed: float,
    *,
    cancelled: bool = False,
    lang: str = "ko",
) -> str:
    """Format a clear status-bar summary showing all 4 categories."""
    c = count_stage_display_statuses(stages)
    if lang == "ko":
        prefix = "분석 취소" if cancelled else "분석 완료"
        return (
            f"{prefix} ({elapsed}초): "
            f"✅ 검사 성공 {c['ok']} · "
            f"⚪ 해당 없음 {c['not_applicable']} · "
            f"🟡 검사 생략 {c['skipped']} · "
            f"🔴 검사 오류 {c['error']}"
        )
    prefix = "Run cancelled" if cancelled else "Run complete"
    return (
        f"{prefix} ({elapsed}s): "
        f"✅ Passed {c['ok']} · "
        f"⚪ N/A {c['not_applicable']} · "
        f"🟡 Skipped {c['skipped']} · "
        f"🔴 Error {c['error']}"
    )


def format_pipeline_display(
    pipeline: dict[str, Any], *, lang: str = "ko"
) -> str:
    """Format the Pipeline tab with readable status badges + raw JSON."""
    is_ko = lang == "ko"
    stages = pipeline.get("stages") or []
    elapsed = pipeline.get("duration_seconds", 0.0)
    cancelled = bool(pipeline.get("cancelled"))
    analyzed_at = str(pipeline.get("analyzed_at") or "-")
    counts = count_stage_display_statuses(stages)

    if is_ko:
        lines = [
            "=== 분석 파이프라인 요약 ===",
            f"검사 일시: {analyzed_at}",
            (
                f"결과 요약: ✅ 검사 성공 {counts['ok']} · "
                f"⚪ 해당 없음 {counts['not_applicable']} · "
                f"🟡 검사 생략 {counts['skipped']} · "
                f"🔴 검사 오류 {counts['error']} (총 {elapsed}초)"
            ),
            "",
            "[단계별 결과]",
        ]
    else:
        lines = [
            "=== Analysis Pipeline Summary ===",
            f"Analyzed at: {analyzed_at}",
            (
                f"Summary: ✅ Passed {counts['ok']} · "
                f"⚪ N/A {counts['not_applicable']} · "
                f"🟡 Skipped {counts['skipped']} · "
                f"🔴 Error {counts['error']} (Total {elapsed}s)"
            ),
            "",
            "[Stage Results]",
        ]

    for idx, stage in enumerate(stages, start=1):
        name = str(stage.get("name", "")).upper()
        raw_st = str(stage.get("status", "unknown"))
        badge = format_stage_status_badge(raw_st, lang=lang)
        dur = stage.get("duration_seconds", 0.0)
        summary = str(stage.get("summary") or "").strip()
        suffix = f" — {summary}" if summary else ""
        lines.append(f"{idx}. {name} | {badge} | {dur}s{suffix}")

    if cancelled:
        lines.append(
            "\n[안내] 사용자 요청으로 분석이 중단되었습니다."
            if is_ko
            else "\n[Notice] Analysis was cancelled by user."
        )

    lines.extend(
        [
            "",
            "=== Raw Pipeline JSON ===",
            json.dumps(pipeline, ensure_ascii=False, indent=2),
        ]
    )
    return "\n".join(lines)
