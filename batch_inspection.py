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


def inspect_batch_script(
    target: Path,
    *,
    max_bytes: int,
) -> dict[str, Any]:
    """Inspect batch command indicators without invoking a shell."""
    try:
        with target.open("rb") as handle:
            raw = handle.read(max_bytes + 1)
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
                finding = {
                    "category": category,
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
            findings.append(
                {
                    "category": "hardcoded_secret",
                    "line": line_number,
                    "detail": "Sensitive assignment detected; value hidden",
                }
            )
            counts["hardcoded_secret"] = counts.get("hardcoded_secret", 0) + 1
        if len(findings) >= _MAX_FINDINGS:
            break

    return {
        "status": "ok",
        "format": "batch",
        "size_bytes": len(raw),
        "finding_count": len(findings),
        "findings_truncated": len(findings) >= _MAX_FINDINGS,
        "counts": counts,
        "findings": findings,
        "execution_performed": False,
    }
