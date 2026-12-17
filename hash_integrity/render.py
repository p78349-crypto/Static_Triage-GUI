"""Text formatting for full and fast integrity comparisons."""

from pathlib import Path
from typing import Any


def format_comparison(report: dict[str, Any]) -> str:
    fast = report.get("comparison_mode") == "fast"
    algorithm = report.get("algorithm", "SHA-256")
    title = (
        "빠른 비교 (전체 무결성 검사 아님)"
        if fast
        else f"{algorithm} 무결성 비교"
    )
    lines = [
        f"=== {title} 결과 ===",
        f"대상: {report['root']}",
        f"기준: {report['baseline_file']}",
        (
            f"검사 {report['scanned_count']}개 | "
            f"변경 {len(report['modified'])}개 | "
            f"추가 {len(report['added'])}개 | "
            f"삭제 {len(report['removed'])}개 | "
            f"변경 없음 {report['unchanged_count']}개"
        ),
    ]
    if fast:
        lines.extend([
            f"해시 재계산 {report.get('hashed_count', 0)}개 | "
            f"기준 해시 재사용 {report.get('reused_count', 0)}개 "
            "(내용 미검증)",
            "주의: 크기와 수정시각이 같아도 파일 내용이 바뀔 수 있습니다. "
            "정확한 확인은 전체 해시 비교를 실행하세요.",
        ])
    filters = report.get("filters")
    if filters is not None:
        gitignore = "적용" if filters["respect_gitignore"] else "미적용"
        source = "적용" if filters["source_only"] else "미적용"
        lines.append(
            f"저장된 필터: .gitignore {gitignore} / 소스·설정만 {source}"
        )
    elif report.get("scope") == "folder_audit":
        lines.append("폴더 점검 이력의 대상 범위와 필터 설정으로 재검사")
    elif Path(report["root"]).is_dir():
        lines.append("이전 기준: 필터 없이 전체 파일 비교")
    if report["modified"]:
        lines.append("\n[변경됨]")
        for entry in report["modified"]:
            path = (
                Path(report["root"]).name
                if entry["rel_path"] == "."
                else entry["rel_path"]
            )
            note = (
                "메타데이터만 변경(내용 해시 동일)"
                if entry["change_type"] == "metadata"
                else "내용 해시 변경"
            )
            lines.append(
                f"  ~ {path} — {note}\n"
                f"      크기: {entry['baseline_size_bytes']} -> "
                f"{entry['current_size_bytes']} bytes\n"
                f"      수정시각(ns): {entry['baseline_mtime_ns']} -> "
                f"{entry['current_mtime_ns']}\n"
                f"      기준: {entry['baseline_sha256']}\n"
                f"      현재: {entry['current_sha256']}\n"
                f"      SHA-512 기준: {entry.get('baseline_sha512') or '-'}\n"
                f"      SHA-512 현재: {entry.get('current_sha512') or '-'}"
            )
    for key, heading, prefix in (
        ("added_details", "추가됨", "+"),
        ("removed_details", "삭제됨", "-"),
    ):
        if report.get(key):
            lines.append(f"\n[{heading}]")
            for entry in report[key]:
                lines.append(
                    f"  {prefix} {entry['rel_path']} | "
                    f"{entry['size_bytes']} bytes | "
                    f"mtime_ns={entry.get('mtime_ns')} | "
                    f"SHA-256={entry['sha256']} | "
                    f"SHA-512={entry.get('sha512', '-')}"
                )
    unchanged = report.get("unchanged_files") or []
    if unchanged:
        lines.append(
            f"\n[동일 — 경로·크기·기준에 기록된 수정시각·{algorithm} 일치]"
        )
        _append_paths(lines, report["root"], unchanged, "=")
    reused = report.get("reused_files") or []
    if reused:
        lines.append("\n[크기·수정시각 동일 — 해시 재사용, 내용 미검증]")
        _append_paths(lines, report["root"], reused, "?")
    if not report["modified"] and not report["added"] and not report["removed"]:
        if fast and report.get("reused_count", 0):
            lines.append(
                "\n변경이 감지되지 않았으나 재사용 파일의 내용은 "
                "검증되지 않았습니다."
            )
        else:
            lines.append("\n모든 파일이 저장된 기준과 일치합니다.")
    return "\n".join(lines)


def _append_paths(
    lines: list[str], root: str, paths: list[str], marker: str
) -> None:
    for path in paths[:100]:
        name = Path(root).name if path == "." else path
        lines.append(f"  {marker} {name}")
    if len(paths) > 100:
        lines.append(
            f"  ... 외 {len(paths) - 100}개 (JSON 보고서에 전체 기록)"
        )


def comparison_status(report: dict[str, Any]) -> str:
    fast = report.get("comparison_mode") == "fast"
    kind = "빠른 비교" if fast else "해시 비교"
    status = (
        f"{kind} 완료: 변경 {len(report['modified'])} / "
        f"추가 {len(report['added'])} / 삭제 {len(report['removed'])}"
    )
    if fast:
        status += f" / 미검증 {report.get('reused_count', 0)}"
    return status
