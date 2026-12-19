"""VirusTotal hash-only lookup and 1-page incident report export."""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
import webbrowser
from pathlib import Path
from typing import Any

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def build_virustotal_url(sha256: str) -> str:
    """Return VirusTotal hash lookup URL without uploading any file."""
    clean = sha256.strip().lower()
    if not _SHA256_RE.match(clean):
        raise ValueError("유효한 64자리 SHA-256 해시가 필요합니다.")
    return f"https://www.virustotal.com/gui/file/{clean}"


def open_virustotal_hash(sha256: str) -> bool:
    """Open VirusTotal hash search page in default browser."""
    url = build_virustotal_url(sha256)
    return bool(webbrowser.open(url))


def build_incident_report_text(
    diag: dict[str, Any],
    trace: dict[str, Any],
    history: list[dict[str, Any]],
    ai_summary: str = "",
) -> str:
    """Build a 1-page plain-text incident summary for offline backup."""
    lines = [
        "=== Static_Triage-GUI 잠긴 파일 진단 리포트 ===",
        f"생성 시각: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"대상 경로: {diag.get('path', '-')}",
        f"실제 경로: {diag.get('real_path', '-')}",
        f"크기: {diag.get('size_bytes', 0)} bytes",
        f"SHA-256: {diag.get('sha256') or '-'}",
        f"시스템 보호: {bool(diag.get('protected'))} | "
        f"읽기 전용: {bool(diag.get('readonly'))}",
        "",
        "[1. 삭제 실패 원인 진단]",
    ]
    for c in diag.get("causes") or ["(진단 결과 없음)"]:
        lines.append(f"  - {c}")
    for p in diag.get("locking_processes") or []:
        lines.append(f"  - 점유 프로세스: PID {p.get('pid')} | {p.get('app_name')}")

    lines.extend(
        ["", f"[2. 지속성 · 재생성 추적 ({trace.get('scan_status', '-')})]"]
    )
    for cl in trace.get("clues") or []:
        lines.append(
            f"  - [{cl.get('source')}] {cl.get('location')}"
            f" -> {cl.get('detail')}"
        )
    if not trace.get("clues"):
        lines.append("  - 발견된 지속성 단서 없음")
    for err in trace.get("errors") or []:
        lines.append(f"  - (미확인 영역) {err}")

    lines.extend(["", "[3. 최근 처리 이력 (최대 10건)]"])
    for it in history[:10]:
        lines.append(
            f"  - [{it.get('timestamp')}] {it.get('action')} -> "
            f"{it.get('status')} | {it.get('path')}"
        )
    if not history:
        lines.append("  - 기록된 이력 없음")

    if ai_summary.strip():
        lines.extend(["", "[4. 로컬 AI 원인 요약 (참고용)]", ai_summary.strip()])

    return "\n".join(lines) + "\n"


def build_incident_report_json(
    diag: dict[str, Any],
    trace: dict[str, Any],
    history: list[dict[str, Any]],
    ai_summary: str = "",
) -> str:
    """Build structured JSON incident report."""
    payload = {
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "diagnosis": diag,
        "persistence_trace": trace,
        "recent_history": history[:20],
        "ai_summary": ai_summary,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def export_incident_report(
    dest: Path,
    diag: dict[str, Any],
    trace: dict[str, Any],
    history: list[dict[str, Any]],
    ai_summary: str = "",
) -> Path:
    """Atomically write .txt or .json incident report."""
    if dest.suffix.lower() == ".json":
        text = build_incident_report_json(diag, trace, history, ai_summary)
    else:
        text = build_incident_report_text(diag, trace, history, ai_summary)
    resolved = dest.resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="lf-rep-", dir=resolved.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(text.encode("utf-8"))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, resolved)
    finally:
        tmp_path.unlink(missing_ok=True)
    return resolved
