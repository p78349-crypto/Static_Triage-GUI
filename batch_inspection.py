"""Heuristic, non-executing checks for Windows batch scripts."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any


_INDICATORS = (
    (
        "powershell_execution",
        re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b", re.IGNORECASE),
        "PowerShell command token",
    ),
    (
        "external_command",
        re.compile(
            r"\b(?:start|call|wscript(?:\.exe)?|cscript(?:\.exe)?|mshta|"
            r"rundll32|regsvr32|wmic)\b|"
            r"\bcmd(?:\.exe)?\s+/[ck]\b|"
            r"(?:^|[\\/\s])[\w.-]+\.(?:exe|com|msi|scr)\b",
            re.IGNORECASE,
        ),
        "External command or launcher token",
    ),
    (
        "network_download",
        re.compile(
            r"\b(?:curl(?:\.exe)?|wget(?:\.exe)?|bitsadmin(?:\.exe)?|"
            r"Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer|"
            r"DownloadFile|DownloadString)\b|"
            r"\bcertutil(?:\.exe)?\b.{0,80}\b-urlcache\b|https?://",
            re.IGNORECASE,
        ),
        "Network or download indicator",
    ),
    (
        "system_configuration_change",
        re.compile(
            r"\bnetsh\b.{0,80}\b(?:advfirewall|firewall)\b|"
            r"\bsc(?:\.exe)?\s+(?:create|config|delete|start|stop)\b|"
            r"\bnet\s+(?:start|stop)\b|"
            r"\breg(?:\.exe)?\s+(?:add|delete)\b|"
            r"\bschtasks(?:\.exe)?\s+/create\b|"
            r"\b(?:New-Service|Set-Service|New-NetFirewallRule|"
            r"Set-NetFirewallProfile|Remove-NetFirewallRule|"
            r"Set-ExecutionPolicy|bcdedit)\b",
            re.IGNORECASE,
        ),
        "Firewall, service, registry, scheduler, or policy token",
    ),
    (
        "admin_privilege",
        re.compile(
            r"\bnet\s+session\b|\bfltmc\b|\brunas(?:\.exe)?\b|"
            r"\bStart-Process\b.{0,80}\b-Verb\s+RunAs\b|"
            r"\b(?:requireAdministrator|highestAvailable)\b",
            re.IGNORECASE,
        ),
        "Administrator check or elevation indicator",
    ),
    (
        "file_delete_or_overwrite",
        re.compile(
            r"\b(?:del|erase|rmdir|rd)\b|"
            r"\b(?:copy|move)\b|"
            r"(?<![&])>{1,2}(?!\s*&[12])|"
            r"\b(?:Remove-Item|Set-Content)\b|"
            r"\b(?:Out-File|Copy-Item|Move-Item)\b.{0,80}\s-Force\b",
            re.IGNORECASE,
        ),
        "Deletion, overwrite, or output redirection indicator",
    ),
)
_SECRET_ASSIGNMENT = re.compile(
    r"\b(?:api[_-]?(?:key|token)|password|passwd|secret|token|"
    r"credential|access[_-]?(?:key|token)|client[_-]?secret|"
    r"private[_-]?key|authorization|auth[_-]?token)\b"
    r"\s*(?:=|:)\s*[\"']?([^\"'\s&]+)",
    re.IGNORECASE,
)
_SECRET_NAMES = (
    r"(?:api[_-]?(?:key|token)|password|passwd|secret|token|"
    r"credential|access[_-]?(?:key|token)|client[_-]?secret|"
    r"private[_-]?key|authorization|auth[_-]?token)"
)
_SECRET_VALUE_ASSIGNMENT = re.compile(
    rf"(?P<prefix>\b{_SECRET_NAMES}\b\s*(?:=|:)\s*)"
    r"(?P<value>\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s&|;,]+)",
    re.IGNORECASE,
)
_SECRET_OPTION = re.compile(
    rf"(?P<prefix>(?:--?|/){_SECRET_NAMES}(?:\s*[=:]\s*|\s+))"
    r"(?P<value>\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s&|;,]+)",
    re.IGNORECASE,
)
_BASIC_AUTH_OPTION = re.compile(
    r"(?P<prefix>(?:--user|--username|-u)(?:\s*[=:]\s*|\s+))"
    r"(?P<value>\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s&|;,]+)",
    re.IGNORECASE,
)
_BEARER_TOKEN = re.compile(
    r"(?P<prefix>\bBearer\s+)(?P<value>[A-Za-z0-9._~+/-]+=*)",
    re.IGNORECASE,
)
_URL_CREDENTIALS = re.compile(
    r"(?i)(https?://)[^/\s@]+@"
)
_EXECUTABLE_TOKEN = re.compile(
    r"(?i)(?:\"(?P<quoted>[^\"]+\.(?:exe|com|msi|scr|bat|cmd))\"|"
    r"(?P<bare>[A-Za-z0-9_%~./\\-]+\.(?:exe|com|msi|scr|bat|cmd)))"
    r"(?=$|[\s,;&|])"
)
_VARIABLE_REFERENCE = re.compile(
    r"^(?:%[^%]+%|![^!]+!|\$\{[^}]+\})$"
)
_SECRET_PLACEHOLDERS = {
    "changeme",
    "change-me",
    "example",
    "sample",
    "none",
    "null",
}
_MAX_FINDINGS = 500
_MAX_COMMAND_PREVIEW_CHARS = 500


def _redact_sensitive_value(match: re.Match[str]) -> str:
    value = match.group("value")
    quote = value[0] if value.startswith(("\"", "'")) else ""
    suffix = quote if quote and value.endswith(quote) else ""
    replacement = f"{quote}[REDACTED]{suffix}"
    return f"{match.group('prefix')}{replacement}"


def redact_sensitive_values(command: str) -> str:
    """Redact recognized credentials before a command is shown in a report."""
    redacted = _URL_CREDENTIALS.sub(r"\1[REDACTED]@", command)
    redacted = _BEARER_TOKEN.sub(_redact_sensitive_value, redacted)
    for pattern in (
        _SECRET_VALUE_ASSIGNMENT,
        _SECRET_OPTION,
        _BASIC_AUTH_OPTION,
    ):
        redacted = pattern.sub(_redact_sensitive_value, redacted)
    if len(redacted) > _MAX_COMMAND_PREVIEW_CHARS:
        redacted = redacted[:_MAX_COMMAND_PREVIEW_CHARS - 3] + "..."
    return redacted


def _extract_execution_target(command: str) -> str | None:
    for match in _EXECUTABLE_TOKEN.finditer(command):
        target = match.group("quoted") or match.group("bare")
        if target and not target.lower().startswith(("http://", "https://")):
            return target
    return None


def _read_bounded_bytes(target: Path, max_bytes: int, chunk_size: int = 65536) -> bytes:
    """Read at most max_bytes + 1 without pre-allocating a huge buffer for large limits."""
    limit = max_bytes + 1
    chunks: list[bytes] = []
    total = 0
    with target.open("rb") as handle:
        while total < limit:
            chunk = handle.read(min(chunk_size, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    return b"".join(chunks)


def classify_batch_finding(category: str) -> tuple[str, bool]:
    """Classify a batch script finding into (severity, likely_benign)."""
    if category in {"hardcoded_secret", "powershell_execution"}:
        return "high", False
    if category in {"network_download", "system_configuration_change"}:
        return "caution", False
    return "review", False


_SCRIPT_REF_RE = re.compile(
    r'(?:^|[\s"&|])(["\']?)(?P<path>[^"\'\r\n<>|]+?\.(?:bat|cmd|py|ps1|vbs))\1(?=$|[\s"&|])',
    re.IGNORECASE,
)


def _normalize_batch_reference(raw_ref: str, script_dir: Path) -> str:
    cleaned = raw_ref.strip().strip("\"'")
    for token in ("%~dp0", "%~dp0\\"):
        if cleaned.lower().startswith(token):
            cleaned = cleaned[len(token):]
    return cleaned.lstrip("\\/") if raw_ref.strip().strip("\"'").lower().startswith("%~dp0") else cleaned


def _extract_batch_child_references(
    target: Path,
    text: str,
    *,
    max_depth: int = 2,
    max_children: int = 8,
    max_bytes: int = 262144,
) -> list[dict[str, Any]]:
    """Statically follow referenced child scripts inside the same directory tree."""
    root_dir = target.parent.resolve()
    visited: set[Path] = {target.resolve()}

    def _scan(current_text: str, current_dir: Path, depth: int) -> list[dict[str, Any]]:
        if depth > max_depth:
            return []
        refs: list[dict[str, Any]] = []
        seen_local: set[str] = set()
        for line_number, raw_line in enumerate(current_text.splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("::") or re.match(r"(?i)^rem(?:\s|$)", line):
                continue
            for match in _SCRIPT_REF_RE.finditer(line):
                raw_ref = match.group("path").strip()
                norm = _normalize_batch_reference(raw_ref, current_dir)
                if not norm or norm.lower() in seen_local:
                    continue
                seen_local.add(norm.lower())
                candidate = Path(norm)
                if not candidate.is_absolute():
                    candidate = current_dir / candidate
                try:
                    resolved = candidate.resolve()
                    in_tree = resolved.is_relative_to(root_dir)
                except OSError:
                    resolved = candidate
                    in_tree = False
                exists = in_tree and resolved.is_file()
                ext = candidate.suffix.lower().lstrip(".")
                entry: dict[str, Any] = {
                    "line": line_number,
                    "reference": raw_ref,
                    "resolved_path": str(resolved) if exists else "",
                    "exists": exists,
                    "kind": ext or "script",
                    "depth": depth,
                    "children": [],
                }
                if exists and resolved not in visited and depth < max_depth and ext in {"bat", "cmd"}:
                    visited.add(resolved)
                    try:
                        child_raw = _read_bounded_bytes(resolved, max_bytes)
                        if len(child_raw) <= max_bytes:
                            child_text = child_raw.decode("utf-8-sig", errors="replace")
                            entry["children"] = _scan(child_text, resolved.parent, depth + 1)
                    except OSError:
                        pass
                refs.append(entry)
                if len(refs) >= max_children:
                    return refs
        return refs

    return _scan(text, root_dir, 1)


def _summarize_severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {"high": 0, "caution": 0, "review": 0, "info": 0}
    for item in findings:
        sev = str(item.get("severity") or "review")
        if sev not in counts:
            counts[sev] = 0
        counts[sev] += 1
    return counts


def inspect_batch_script(
    target: Path,
    *,
    max_bytes: int,
) -> dict[str, Any]:
    """Inspect batch command indicators without invoking a shell."""
    try:
        raw = _read_bounded_bytes(target, max_bytes)
    except OSError as exc:
        return {
            "status": "error",
            "format": "batch",
            "findings": [],
            "error": f"{type(exc).__name__}: {exc}",
        }

    if len(raw) > max_bytes:
        return {
            "status": "limited",
            "format": "batch",
            "size_bytes": len(raw),
            "findings": [],
            "error": f"Script exceeds the {max_bytes}-byte inspection limit.",
        }

    text = raw.decode("utf-8-sig", errors="replace")
    findings: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        is_comment = (
            line.startswith("::")
            or re.match(r"(?i)^rem(?:\s|$)", line)
        )
        if not line or is_comment:
            continue
        for category, pattern, detail in _INDICATORS:
            if pattern.search(line):
                severity, likely_benign = classify_batch_finding(category)
                finding = {
                    "category": category,
                    "severity": severity,
                    "likely_benign": likely_benign,
                    "line": line_number,
                    "detail": detail,
                }
                if category == "external_command":
                    preview = redact_sensitive_values(line)
                    finding["command_preview"] = preview
                    finding["execution_target"] = (
                        _extract_execution_target(preview)
                    )
                findings.append(finding)
                counts[category] = counts.get(category, 0) + 1
        secret = _SECRET_ASSIGNMENT.search(line)
        secret_value = secret.group(1).strip("\"'") if secret else ""
        is_placeholder = (
            secret_value.lower() in _SECRET_PLACEHOLDERS
            or secret_value.lower().startswith(("your_", "replace", "xxx"))
            or bool(_VARIABLE_REFERENCE.fullmatch(secret_value))
        )
        if secret and secret_value and not is_placeholder:
            severity, likely_benign = classify_batch_finding("hardcoded_secret")
            findings.append(
                {
                    "category": "hardcoded_secret",
                    "severity": severity,
                    "likely_benign": likely_benign,
                    "line": line_number,
                    "detail": "Sensitive assignment detected; value hidden",
                }
            )
            counts["hardcoded_secret"] = counts.get("hardcoded_secret", 0) + 1
        if len(findings) >= _MAX_FINDINGS:
            break

    child_references = _extract_batch_child_references(
        target,
        text,
        max_bytes=min(max_bytes, 262144),
    )

    return {
        "status": "ok",
        "format": "batch",
        "size_bytes": len(raw),
        "finding_count": len(findings),
        "findings_truncated": len(findings) >= _MAX_FINDINGS,
        "counts": counts,
        "severity_counts": _summarize_severity_counts(findings),
        "child_references": child_references,
        "findings": findings,
        "execution_performed": False,
    }
