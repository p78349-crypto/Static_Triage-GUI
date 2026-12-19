"""Text formatters for the Locked File Manager dialog."""

from __future__ import annotations

from typing import Any


_ZONE_LABELS = {
    "0": "내 컴퓨터 / 로컬 영역",
    "1": "로컬 인트라넷 영역",
    "2": "신뢰할 수 있는 사이트 영역",
    "3": "인터넷 / 외부 다운로드 영역",
    "4": "제한된 사이트 영역",
}


def format_diag_text(diag: dict[str, Any]) -> str:
    """Format locked-file diagnosis output."""
    lines = [
        "=== 잠긴 파일 진단 결과 ===",
        f"대상 경로: {diag.get('path', '-')}",
        f"실제 경로: {diag.get('real_path', '-')}",
        f"존재 여부: {'존재함' if diag.get('exists') else '없음'}",
        f"크기: {diag.get('size_bytes', 0)} bytes",
        f"SHA-256: {diag.get('sha256') or '(계산 불가)'}",
        f"시스템 보호: {'예 (삭제 차단)' if diag.get('protected') else '아니오'}",
        f"읽기 전용: {'예' if diag.get('readonly') else '아니오'}",
        "",
        "[진단된 원인]",
    ]
    for c in diag.get("causes", []):
        lines.append(f"  • {c}")

    procs = diag.get("locking_processes") or []
    if procs:
        lines.append("\n[점유 중인 프로그램 (Restart Manager)]")
        for p in procs:
            hint = f" — {p['hint']}" if p.get("hint") else ""
            lines.append(f"  • PID {p['pid']} | {p['app_name']}{hint}")

    zone = diag.get("zone_info") or {}
    if zone:
        lines.append("\n[다운로드 출처 (Zone.Identifier)]")
        for k in ("ZoneId", "HostUrl", "ReferrerUrl"):
            if zone.get(k):
                val = str(zone[k])
                if k == "ZoneId" and val in _ZONE_LABELS:
                    val = f"{val} ({_ZONE_LABELS[val]})"
                lines.append(f"  • {k}: {val}")

    lines.extend(
        [
            "",
            "[권장 안내]",
            "  1) 가능하면 영구 삭제 전 '안전 격리'를 먼저 사용하세요.",
            "  2) 점유 프로그램이 있으면 닫은 뒤 재시도하세요.",
            "  3) 재부팅 후에도 다시 생기면 '재생성 추적' / 'PC 점검'을 확인하세요.",
        ]
    )
    return "\n".join(lines)


def format_trace_text(
    trace: dict[str, Any], watch_res: dict[str, Any]
) -> str:
    """Format persistence trace and resurrection watchlist check results."""
    lines = [
        "=== 재생성 원인 추적 (읽기 전용) ===",
        f"대상: {trace['target']}",
        f"점검 상태: {trace['scan_status']}",
        "",
        "[지속성 · 클라우드 동기화 단서]",
    ]
    if trace["clues"]:
        for cl in trace["clues"]:
            lines.append(
                f"  • [{cl['source']}] {cl['location']} -> {cl['detail']}"
            )
    else:
        lines.append("  • 등록된 자동실행·서비스·예약작업·동기화 단서 없음")
    if trace["errors"]:
        lines.append("\n[권한/조회 제한으로 미확인된 영역]")
        for err in trace["errors"]:
            lines.append(f"  • {err}")

    re_list = watch_res.get("resurrected") or []
    lines.append(
        f"\n[감시 명단 재등장 점검 (총 {watch_res['checked_count']}건)]"
    )
    if re_list:
        for item in re_list:
            lines.append(
                f"  🔴 재등장 탐지: {item['path']} "
                f"(동일 해시={item['same_hash']})"
            )
    else:
        lines.append("  • 재등장한 감시 대상 없음")

    lines.extend(
        [
            "",
            "[포맷 후에도 재발 시 점검 체크리스트]",
            "  1) OneDrive/Google Drive 등 클라우드 원격 휴지통 확인",
            "  2) D:/USB/NAS 등 보조 매체 동일 해시 사본 검색",
            "  3) 오프라인 클린 USB 부팅 재설치 및 UEFI/네트워크 격리",
        ]
    )
    return "\n".join(lines)


def format_dups_text(
    sha: str, sel: str, res: dict[str, Any]
) -> str:
    """Format duplicate SHA-256 search results."""
    lines = [
        "=== 동일 SHA-256 사본 검색 결과 ===",
        f"기준 SHA-256: {sha}",
        f"검색 폴더: {sel}",
        f"스캔 파일: {res['scanned_count']}건 (상한 도달={res['truncated']})",
        "",
        f"[일치 파일 ({len(res['matches'])}건)]",
    ]
    for m in res["matches"]:
        lines.append(f"  • {m}")
    if res["errors"]:
        lines.append(f"\n[읽기 오류 ({len(res['errors'])}건)]")
        for err in res["errors"][:20]:
            lines.append(f"  • {err}")
    return "\n".join(lines)


def format_history_text(items: list[dict[str, Any]]) -> str:
    """Format locked-file history entries."""
    if not items:
        return "기록된 잠긴 파일 처리 이력이 없습니다."
    lines = ["=== 잠긴 파일 처리 이력 (최신순) ==="]
    for it in items[:40]:
        lines.append(
            f"[{it.get('timestamp')}] {it.get('action')} -> "
            f"{it.get('status')} | {it.get('path')} | "
            f"SHA256={str(it.get('sha256', ''))[:16]}... | "
            f"{it.get('detail', '')}"
        )
    return "\n".join(lines)


from locked_file_manager.vault_expiry import (
    DEFAULT_RETENTION_DAYS,
    find_expired_vault_items,
)


def format_vault_list_text(items: list[dict[str, Any]]) -> str:
    """Format quarantined vault items with 30-day expiry notice."""
    if not items:
        return "보안 격리 보관함이 비어 있습니다."
    expired = find_expired_vault_items(
        items, max_age_days=DEFAULT_RETENTION_DAYS
    )
    lines = [
        f"=== 보안 격리 보관함 ({len(items)}건 — 실행 불가 상태 보관) ==="
    ]
    if expired:
        lines.append(
            f"[만료 알림] {DEFAULT_RETENTION_DAYS}일 경과 항목 {len(expired)}건 "
            "— '만료 정리' 버튼으로 확인 후 비울 수 있습니다."
        )
    for idx, it in enumerate(items, start=1):
        vid = str(it.get("vault_id", ""))[:12]
        lines.append(
            f"{idx}. [ID:{vid}] {it.get('original_name')} | "
            f"격리일시={it.get('quarantined_at')} | "
            f"상태={it.get('status')}\n"
            f"   원본경로: {it.get('original_path')}\n"
            f"   SHA-256: {it.get('sha256')}"
        )
    return "\n".join(lines)
