"""AI context builder: deobfuscation, triage metadata & history delta."""

from __future__ import annotations

import base64
import re
from datetime import datetime
from typing import Any

_PS_ENC_RE = re.compile(
    r"(?:-enc|-encodedcommand)\s+([A-Za-z0-9+/=]{12,})",
    re.IGNORECASE,
)
_CARET_RE = re.compile(r"\^([A-Za-z0-9:/._\\?&=-])")
_URL_IP_RE = re.compile(
    r"(?:https?://[^\s'\"<>]+|\b(?:\d{1,3}\.){3}\d{1,3}\b)"
)


def deobfuscate_command_snippet(text: str) -> dict[str, Any]:
    """Decode Base64 -EncodedCommand and strip cmd caret obfuscation."""
    caret_cleaned = _CARET_RE.sub(r"\1", text)
    decoded_parts: list[str] = []
    for match in _PS_ENC_RE.finditer(caret_cleaned):
        b64 = match.group(1)
        try:
            raw = base64.b64decode(b64, validate=True)
            dec = raw.decode("utf-16le", errors="replace").strip()
            if not dec or "\x00" in dec:
                dec = raw.decode("utf-8", errors="replace").strip()
            if dec:
                decoded_parts.append(dec[:400])
        except Exception:
            continue

    combined = f"{caret_cleaned}\n" + "\n".join(decoded_parts)
    indicators = sorted(set(_URL_IP_RE.findall(combined)))[:15]
    return {
        "raw": text[:240],
        "caret_cleaned": caret_cleaned[:240] if caret_cleaned != text else "",
        "decoded_commands": decoded_parts,
        "indicators": indicators,
    }


def extract_deobfuscated_clues(
    clues: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Run deterministic 1st-pass deobfuscation on persistence clues."""
    out: list[dict[str, Any]] = []
    for cl in clues[:30]:
        detail = str(cl.get("detail") or "")
        info = deobfuscate_command_snippet(detail)
        if (
            info["caret_cleaned"]
            or info["decoded_commands"]
            or info["indicators"]
        ):
            info["location"] = str(cl.get("location") or "")
            out.append(info)
    return out


def classify_execution_location(path_str: str) -> str:
    """Classify path location for false-positive context."""
    low = path_str.lower()
    if "\\appdata\\" in low or "\\temp\\" in low or "\\tmp\\" in low:
        return "AppData/Temp (비표준·임시 실행 경로)"
    if "\\downloads\\" in low:
        return "Downloads (사용자 다운로드 경로)"
    if "\\program files" in low:
        return "Program Files (표준 설치 경로)"
    if "\\onedrive\\" in low or "\\dropbox\\" in low:
        return "Cloud Sync (동기화 폴더)"
    return "Other"


def summarize_history_deltas(
    history: list[dict[str, Any]],
    target_path: str,
    sha256: str = "",
) -> dict[str, Any]:
    """Compress recent matching history into timestamp deltas (max 10)."""
    norm_path = target_path.strip().lower()
    norm_sha = sha256.strip().lower()
    matched: list[dict[str, Any]] = []
    for it in history:
        p = str(it.get("path") or "").strip().lower()
        s = str(it.get("sha256") or "").strip().lower()
        if (norm_path and p == norm_path) or (norm_sha and s == norm_sha):
            matched.append(it)
        if len(matched) >= 10:
            break

    timestamps: list[str] = []
    parsed_dt: list[datetime] = []
    for it in matched:
        ts = str(it.get("timestamp") or "").strip()
        if not ts:
            continue
        timestamps.append(ts)
        try:
            parsed_dt.append(datetime.strptime(ts, "%Y-%m-%d %H:%M:%S"))
        except ValueError:
            pass

    deltas_sec: list[int] = []
    for idx in range(len(parsed_dt) - 1):
        diff = int((parsed_dt[idx] - parsed_dt[idx + 1]).total_seconds())
        deltas_sec.append(max(0, diff))

    return {
        "matched_count": len(matched),
        "recent_timestamps": timestamps,
        "intervals_seconds": deltas_sec,
        "recent_actions": [
            f"{it.get('action')}:{it.get('status')}" for it in matched[:5]
        ],
    }


def extract_triage_metadata(
    target_path: str, report: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Extract minimal signature/packer/location metadata for FP context."""
    meta: dict[str, Any] = {
        "location_class": classify_execution_location(target_path),
    }
    if not isinstance(report, dict):
        return meta
    packer = report.get("packer") or {}
    if packer:
        meta["likely_packed"] = bool(packer.get("likely_packed"))
        meta["packer"] = packer.get("packer") or "none"
    rea = report.get("rea") or {}
    certs = rea.get("certificates") or {}
    if certs:
        meta["signed"] = bool(certs.get("signed"))
    tools = report.get("tools") or {}
    capa = tools.get("capa") or {}
    if capa.get("status") == "ok" and isinstance(capa.get("output"), dict):
        meta["capa_rule_count"] = len(capa["output"].get("rules") or {})
    yara = tools.get("yara") or {}
    if yara.get("status") == "ok" and isinstance(yara.get("output"), list):
        meta["yara_match_count"] = len(yara["output"])
    return meta
