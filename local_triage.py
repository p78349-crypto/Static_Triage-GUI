"""Lightweight local static triage CLI backed by Decepticon's pure-Python
reversing modules and an optional local OpenAI-compatible LLM endpoint
(e.g. llama-server / koboldcpp serving Qwen4-35B-A3B).

Runs on Python 3.12+ with zero third-party packages required.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import html
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

try:
    import winreg
except ImportError:
    winreg = None  # type: ignore[assignment]

_BASE_DIR = Path(__file__).resolve().parent


def _resolve_rea_entry() -> Path:
    env_path = os.environ.get("REA_ENTRY_PATH", "").strip()
    candidates = [
        *(Path(env_path) for _ in (0,) if env_path),
        _BASE_DIR / "rea" / "scripts" / "rea.mjs",
        _BASE_DIR / "rea-main" / "scripts" / "rea.mjs",
        _BASE_DIR.parent / "rea" / "scripts" / "rea.mjs",
        _BASE_DIR.parent / "rea-main" / "scripts" / "rea.mjs",
    ]
    for p in candidates:
        if p.is_file():
            return p
    return _BASE_DIR / "rea" / "scripts" / "rea.mjs"


def _resolve_reversing_dir() -> Path:
    env_dir = os.environ.get("DECEPTICON_REVERSING_DIR", "").strip()
    rel_sub = Path("packages") / "decepticon" / "decepticon" / "tools" / "reversing"
    candidates = [
        *(Path(env_dir) for _ in (0,) if env_dir),
        _BASE_DIR / "Decepticon" / rel_sub,
        _BASE_DIR / "Decepticon-main" / rel_sub,
        _BASE_DIR / rel_sub,
        _BASE_DIR.parent / "Decepticon" / rel_sub,
        _BASE_DIR.parent / "Decepticon-main" / rel_sub,
        _BASE_DIR / "reversing",
    ]
    for p in candidates:
        if (p / "binary.py").is_file():
            return p
    return _BASE_DIR / "Decepticon" / rel_sub


REA_ENTRY = _resolve_rea_entry()
REVERSING_DIR = _resolve_reversing_dir()

TEXT_EXTENSIONS = {
    ".ps1",
    ".psm1",
    ".bat",
    ".cmd",
    ".vbs",
    ".js",
    ".ts",
    ".py",
    ".sh",
    ".json",
    ".txt",
    ".xml",
    ".yml",
    ".yaml",
}

SECURITY_KEYWORDS = (
    "license",
    "serial",
    "hwid",
    "ed25519",
    "hmac",
    "password",
    "passwd",
    "secret",
    "private_key",
    "public_key",
    "master_key",
    "activation",
    "unlock",
    "bypass",
    "admin",
)


def _load_reversing_modules():
    loaded = {}
    for name in ("binary", "packer", "strings", "symbols"):
        mod_name = f"decepticon_local_{name}"
        spec = importlib.util.spec_from_file_location(mod_name, REVERSING_DIR / f"{name}.py")
        if spec is None or spec.loader is None:
            raise RuntimeError(f"Failed to load {REVERSING_DIR / f'{name}.py'}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
        loaded[name] = mod
    return loaded


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def analyze_file(target: Path, min_str_len: int = 5) -> dict[str, Any]:
    mods = _load_reversing_modules()
    binary_mod = mods["binary"]
    packer_mod = mods["packer"]
    strings_mod = mods["strings"]
    symbols_mod = mods["symbols"]

    info = binary_mod.identify_binary(str(target))
    packer = packer_mod.detect_packer(str(target))
    extracted = strings_mod.extract_strings(str(target), min_length=min_str_len)
    grouped = strings_mod.group_by_category(extracted)
    sym_report = symbols_mod.summarize_symbols([s.text for s in extracted])

    interesting_strings: dict[str, list[str]] = {}
    for cat in ("url", "ip", "email", "secret", "crypto", "path", "version", "import"):
        seen: list[str] = []
        for s in grouped.get(cat, []):
            if s.text not in seen:
                seen.append(s.text)
            if len(seen) >= 30:
                break
        if seen:
            interesting_strings[cat] = seen

    security_hints: list[str] = []
    for s in extracted:
        low = s.text.lower()
        if any(kw in low for kw in SECURITY_KEYWORDS):
            val = s.text.strip()
            if val and val not in security_hints and len(val) <= 140:
                security_hints.append(val)
            if len(security_hints) >= 25:
                break

    result: dict[str, Any] = {
        "file": str(target),
        "size_bytes": target.stat().st_size,
        "sha256": _sha256_file(target),
        "binary": info.to_dict(),
        "packer": packer.to_dict(),
        "symbols": sym_report.to_dict(),
        "string_counts": {k: len(v) for k, v in grouped.items()},
        "interesting_strings": interesting_strings,
        "security_hints": security_hints,
    }

    if target.suffix.lower() in TEXT_EXTENSIONS:
        try:
            raw_bytes = target.read_bytes()
            if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
                raw = raw_bytes.decode("utf-16", errors="replace")
            elif raw_bytes.startswith(b"\xef\xbb\xbf"):
                raw = raw_bytes.decode("utf-8-sig", errors="replace")
            else:
                try:
                    raw = raw_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    raw = raw_bytes.decode("cp949", errors="replace")
            result["script_preview"] = raw[:6000]
        except OSError:
            pass

    return result


def _run_rea_cmd(subcmd: str, target: Path, timeout: int = 20) -> dict[str, Any] | None:
    node_exe = shutil.which("node")
    if not node_exe or not REA_ENTRY.is_file():
        return None
    try:
        proc = subprocess.run(
            [node_exe, str(REA_ENTRY), subcmd, str(target), "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return {"error": proc.stderr.strip() or f"exit={proc.returncode}"}
        data = json.loads(proc.stdout)
        return data.get("normalized_result", data)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        return {"error": str(exc)}


def run_rea_inspection(target: Path) -> dict[str, Any]:
    """Run REA v6.8.0 offline static inspectors without executing the target."""
    if not REA_ENTRY.is_file():
        return {"available": False, "reason": f"REA not found at {REA_ENTRY}"}

    ext = target.suffix.lower()
    out: dict[str, Any] = {"available": True, "version": "6.8.0", "checks": {}}

    if ext in {".exe", ".dll", ".pyd", ".sys", ".ocx", ".scr", ".cpl"}:
        for cmd in (
            "inspect-binary-hardening",
            "inspect-pe-certificates",
            "inspect-pe-imports",
            "inspect-pe-load-config",
        ):
            res = _run_rea_cmd(cmd, target)
            if res is not None:
                out["checks"][cmd] = res
    elif ext in {".js", ".mjs", ".cjs", ".asar"}:
        res = _run_rea_cmd("analyze-javascript-application", target)
        if res is not None:
            out["checks"]["analyze-javascript-application"] = res
    else:
        res = _run_rea_cmd("inspect-byte-entropy", target)
        if res is not None:
            out["checks"]["inspect-byte-entropy"] = res

    return out


AUDIT_SKIP_DIRS = {
    "__pycache__",
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "site-packages",
    "vendor",
    "ffmpeg",
}

RUNTIME_PATH_PARTS = {
    "python",
    "runtime",
    "kordoc_runtime",
    "dlls",
    "lib",
}

AUDIT_EXTENSIONS = {
    ".py",
    ".pyd",
    ".exe",
    ".dll",
    ".vbs",
    ".ps1",
    ".bat",
    ".cmd",
    ".bin",
    ".serial",
    ".json",
}


BINARY_EXTENSIONS = {".exe", ".dll", ".pyd", ".so", ".bin"}


def _load_gitignore_patterns(root_dir: Path) -> list[str]:
    gi = root_dir / ".gitignore"
    if not gi.is_file():
        return []
    patterns: list[str] = []
    for raw in gi.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line)
    return patterns


def _is_gitignored(rel_posix: str, patterns: list[str]) -> bool:
    ignored = False
    parts = rel_posix.split("/")
    for pat in patterns:
        negate = pat.startswith("!")
        rule = pat[1:] if negate else pat
        rule_clean = rule.lstrip("/").rstrip("/")
        if not rule_clean:
            continue
        matched = (
            fnmatch.fnmatch(rel_posix, rule_clean)
            or fnmatch.fnmatch(rel_posix, f"{rule_clean}/*")
            or any(fnmatch.fnmatch(p, rule_clean) for p in parts)
        )
        if matched:
            ignored = not negate
    return ignored


def audit_directory(
    root_dir: Path,
    max_files: int = 1500,
    *,
    respect_gitignore: bool = False,
    source_only: bool = False,
) -> dict[str, Any]:
    """Scan a distribution folder for pre-release security/exposure posture."""
    rows: list[dict[str, Any]] = []
    skipped_runtime = 0
    gi_patterns = _load_gitignore_patterns(root_dir) if respect_gitignore else []

    for path in sorted(root_dir.rglob("*")):
        if not path.is_file():
            continue
        if any(part in AUDIT_SKIP_DIRS for part in path.parts):
            skipped_runtime += 1
            continue
        rel_posix = path.relative_to(root_dir).as_posix()
        if gi_patterns and _is_gitignored(rel_posix, gi_patterns):
            skipped_runtime += 1
            continue
        ext = path.suffix.lower()
        if ext not in AUDIT_EXTENSIONS:
            continue
        if source_only and ext in BINARY_EXTENSIONS:
            skipped_runtime += 1
            continue
        if len(rows) >= max_files:
            break

        try:
            rep = analyze_file(path)
        except OSError:
            continue

        ent = rep["packer"].get("entropy", 0.0)
        risk = rep["symbols"].get("risk_score", 0)
        interesting = rep.get("interesting_strings", {})
        secret_cnt = len(interesting.get("secret", [])) + len(interesting.get("crypto", []))
        net_cnt = len(interesting.get("url", [])) + len(interesting.get("ip", []))
        hint_cnt = len(rep.get("security_hints", []))

        flags: list[str] = []
        if ext == ".vbs":
            flags.append("VBS_백신오탐주의")
        if ext == ".py" and path.stat().st_size > 2048:
            flags.append("평문_PY_대용량")
        if ext in {".bin", ".serial"} and ent < 5.0:
            flags.append("저엔트로피_데이터(평문의심)")
        if secret_cnt > 0:
            flags.append(f"시크릿/키노출({secret_cnt})")
        if hint_cnt > 0:
            flags.append(f"보안키워드({hint_cnt})")
        if net_cnt > 0:
            flags.append(f"URL/IP노출({net_cnt})")
        if risk > 0:
            flags.append(f"위험API({risk})")

        rel = str(path.relative_to(root_dir))
        rel_parts_lower = {part.lower() for part in Path(rel).parts[:-1]}
        is_runtime = bool(rel_parts_lower & RUNTIME_PATH_PARTS)
        is_binary = ext in BINARY_EXTENSIONS
        rows.append(
            {
                "rel_path": rel,
                "full_path": str(path),
                "ext": ext,
                "is_runtime": is_runtime,
                "is_binary": is_binary,
                "size_bytes": rep["size_bytes"],
                "entropy": ent,
                "risk_score": risk,
                "secret_count": secret_cnt,
                "security_hint_count": hint_cnt,
                "net_count": net_cnt,
                "flags": flags if flags else ["양호"],
            }
        )

    app_items = [r for r in rows if not r["is_runtime"]]
    runtime_items = [r for r in rows if r["is_runtime"]]
    source_items = [r for r in app_items if not r["is_binary"]]
    binary_items = [r for r in app_items if r["is_binary"]]
    flagged = [r for r in rows if r["flags"] != ["양호"]]
    app_flagged = [r for r in app_items if r["flags"] != ["양호"]]
    return {
        "root": str(root_dir),
        "respect_gitignore": respect_gitignore,
        "source_only": source_only,
        "scanned_count": len(rows),
        "flagged_count": len(flagged),
        "app_scanned_count": len(app_items),
        "app_flagged_count": len(app_flagged),
        "source_scanned_count": len(source_items),
        "binary_scanned_count": len(binary_items),
        "runtime_scanned_count": len(runtime_items),
        "skipped_runtime_files": skipped_runtime,
        "app_items": app_items,
        "items": rows,
    }


def diff_folder_audit(current_audit: dict[str, Any], baseline_json_path: Path) -> dict[str, Any]:
    """Compare current folder audit against a previously saved JSON report."""
    raw = json.loads(baseline_json_path.read_text(encoding="utf-8"))
    base_report = raw.get("report", raw) if isinstance(raw, dict) else {}
    base_items_list = base_report.get("items") or base_report.get("app_items") or []
    base_map = {it.get("rel_path"): it for it in base_items_list if it.get("rel_path")}
    cur_map = {it.get("rel_path"): it for it in current_audit.get("items", []) if it.get("rel_path")}

    new_flagged: list[dict[str, Any]] = []
    resolved: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    unchanged_flagged = 0

    for rel, cur in cur_map.items():
        cur_bad = cur.get("flags") != ["양호"]
        prev = base_map.get(rel)
        if prev is None:
            if cur_bad:
                new_flagged.append(cur)
            continue
        prev_bad = prev.get("flags") != ["양호"]
        if not prev_bad and cur_bad:
            new_flagged.append(cur)
        elif prev_bad and not cur_bad:
            resolved.append({"rel_path": rel, "prev_flags": prev.get("flags"), "reason": "양호 전환"})
        elif cur_bad:
            if (
                cur.get("risk_score") != prev.get("risk_score")
                or cur.get("secret_count") != prev.get("secret_count")
                or cur.get("flags") != prev.get("flags")
            ):
                changed.append(
                    {
                        "rel_path": rel,
                        "prev_risk": prev.get("risk_score", 0),
                        "cur_risk": cur.get("risk_score", 0),
                        "prev_flags": prev.get("flags"),
                        "cur_flags": cur.get("flags"),
                    }
                )
            else:
                unchanged_flagged += 1

    for rel, prev in base_map.items():
        if rel not in cur_map and prev.get("flags") != ["양호"]:
            resolved.append({"rel_path": rel, "prev_flags": prev.get("flags"), "reason": "파일 제거됨"})

    return {
        "baseline_file": str(baseline_json_path),
        "new_flagged": new_flagged,
        "resolved": resolved,
        "changed": changed,
        "unchanged_flagged_count": unchanged_flagged,
    }


def fetch_llm_models(base_url: str, timeout: int = 3) -> tuple[bool, list[str]]:
    """Query OpenAI-compatible /v1/models (Ollama & llama-server) and return (ok, model_ids)."""
    url = base_url.strip().rstrip("/")
    if not url:
        return False, []
    models_url = f"{url}/models" if url.endswith("/v1") else f"{url}/v1/models"
    root_url = url[:-3] if url.endswith("/v1") else url
    models: list[str] = []
    ok = False
    try:
        req = urllib.request.Request(models_url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                ok = True
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                for item in data.get("data", []) or []:
                    mid = str(item.get("id", "")).strip()
                    if mid and mid not in models:
                        models.append(mid)
    except Exception:
        pass

    if not ok:
        for probe in (f"{root_url}/health", f"{root_url}/api/tags"):
            try:
                with urllib.request.urlopen(probe, timeout=timeout) as resp:
                    if resp.status == 200:
                        ok = True
                        if probe.endswith("/api/tags"):
                            data = json.loads(resp.read().decode("utf-8", errors="replace"))
                            for item in data.get("models", []) or []:
                                mid = str(item.get("name", "")).strip()
                                if mid and mid not in models:
                                    models.append(mid)
                        break
            except Exception:
                continue
    return ok, models


def render_markdown_report(report: dict[str, Any], ai_summary: str = "") -> str:
    """Render single-file, folder-audit, or PC-audit report as Markdown."""
    lines: list[str] = ["# Decepticon Triage Report\n"]
    if "items" in report:
        lines.append(f"- **Root**: `{report.get('root')}`")
        lines.append(
            f"- **Scanned**: {report.get('scanned_count', 0)} "
            f"(Flagged: {report.get('flagged_count', 0)}, App: {report.get('app_scanned_count', 0)})\n"
        )
        lines.append("## Flagged / App Items\n")
        lines.append("| Path | Risk | Secret | Flags |")
        lines.append("|---|---:|---:|---|")
        for it in report.get("app_items") or report.get("items", []):
            flags = ", ".join(it.get("flags", []))
            lines.append(
                f"| `{it.get('rel_path')}` | {it.get('risk_score', 0)} | {it.get('secret_count', 0)} | {flags} |"
            )
    elif report.get("kind") == "local_pc_audit":
        lines.append(f"- **Exposed Ports**: {report.get('exposed_ports_count', 0)}")
        lines.append(
            f"- **Startup Entries**: {len(report.get('startup_registry', [])) + len(report.get('startup_files', []))}"
        )
    else:
        lines.append(f"- **File**: `{report.get('file')}`")
        lines.append(f"- **SHA-256**: `{report.get('sha256')}`")
        lines.append(f"- **Risk Score**: {report.get('symbols', {}).get('risk_score', 0)}")
    if ai_summary:
        lines.append("\n## AI Summary\n")
        lines.append(ai_summary)
    return "\n".join(lines) + "\n"


def render_html_report(report: dict[str, Any], ai_summary: str = "") -> str:
    """Render a self-contained offline HTML triage report."""
    esc = html.escape
    body_rows: list[str] = []
    if "items" in report:
        title = f"Folder Audit — {esc(str(report.get('root', '')))}"
        meta = (
            f"Scanned: {report.get('scanned_count', 0)} | "
            f"Flagged: {report.get('flagged_count', 0)} | "
            f"App: {report.get('app_scanned_count', 0)}"
        )
        for it in report.get("app_items") or report.get("items", []):
            flags = esc(", ".join(it.get("flags", [])))
            cls = "ok" if it.get("flags") == ["양호"] else "warn"
            body_rows.append(
                f"<tr class='{cls}'><td><code>{esc(str(it.get('rel_path')))}</code></td>"
                f"<td>{it.get('risk_score', 0)}</td><td>{it.get('secret_count', 0)}</td>"
                f"<td>{it.get('entropy', 0.0):.3f}</td><td>{flags}</td></tr>"
            )
        table_html = (
            "<table><thead><tr><th>Path</th><th>Risk</th><th>Secret</th><th>Entropy</th><th>Flags</th></tr></thead>"
            f"<tbody>{''.join(body_rows)}</tbody></table>"
        )
    else:
        title = f"Triage Report — {esc(str(report.get('file') or report.get('kind') or 'Report'))}"
        meta = f"SHA-256: {esc(str(report.get('sha256', '-')))} | Risk: {report.get('symbols', {}).get('risk_score', 0)}"
        table_html = f"<pre>{esc(json.dumps(report, ensure_ascii=False, indent=2))}</pre>"

    ai_block = f"<h2>AI Summary</h2><pre>{esc(ai_summary)}</pre>" if ai_summary else ""
    return (
        "<!doctype html><html lang='ko'><head><meta charset='utf-8'>"
        f"<title>{title}</title>"
        "<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:24px;line-height:1.5}"
        "h1,h2{color:#93c5fd}table{width:100%;border-collapse:collapse;margin-top:12px}"
        "th,td{border:1px solid #334155;padding:6px 10px;text-align:left;font-size:13px}"
        "th{background:#1e293b}tr.warn{background:#1e1b2e}pre{background:#1e293b;padding:12px;border-radius:8px;overflow:auto}</style>"
        f"</head><body><h1>{title}</h1><p>{meta}</p>{ai_block}<h2>Details</h2>{table_html}</body></html>"
    )


def query_folder_audit_llm(
    audit: dict[str, Any],
    base_url: str,
    model: str,
    timeout: int = 120,
) -> str:
    endpoint = base_url.rstrip("/") + "/chat/completions"
    app_flagged = [
        r for r in audit.get("app_items", []) if r.get("flags") != ["양호"]
    ]
    app_flagged.sort(
        key=lambda x: (
            -x.get("secret_count", 0),
            -x.get("security_hint_count", 0),
            -x.get("risk_score", 0),
        )
    )
    runtime_flagged_cnt = sum(
        1
        for r in audit.get("items", [])
        if r.get("is_runtime") and r.get("flags") != ["양호"]
    )
    compact = {
        "root": audit.get("root"),
        "app_scanned_count": audit.get("app_scanned_count"),
        "app_flagged_count": audit.get("app_flagged_count"),
        "runtime_scanned_count": audit.get("runtime_scanned_count"),
        "runtime_flagged_count": runtime_flagged_cnt,
        "top_app_flagged_items": app_flagged[:45],
    }
    system_prompt = (
        "당신은 소프트웨어 배포 전 보안 검수 전문가입니다. "
        "배포 예정 폴더의 일괄 정적 점검 결과를 보고, 외부 배포 전에 반드시 확인·수정·제거해야 할 사항을 "
        "1) 최우선 조치 TOP 5 (시크릿/캐시 잔여물, 평문 핵심 .py, .pyd 보안 키워드 노출 등), "
        "2) 백신 오탐 가능 항목(.vbs, Cython .pyd 기본 임포트 등), "
        "3) 배포 준비도 종합 판정 순으로 한국어로 간결하게 정리하세요."
    )
    body = {
        "model": model,
        "temperature": 0.2,
        "messages": [
            {"role": "system", "content": system_prompt},
            {
                "role": "user",
                "content": f"다음 배포 폴더 일괄 점검 결과를 분석해 주세요:\n\n```json\n{json.dumps(compact, ensure_ascii=False, indent=2)}\n```",
            },
        ],
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return data["choices"][0]["message"]["content"]
    except urllib.error.URLError as exc:
        return f"[LLM 연결 실패: {endpoint} — {exc}]"
    except (KeyError, IndexError, json.JSONDecodeError) as exc:
        return f"[LLM 응답 파싱 실패: {exc}]"


def query_local_llm(
    report: dict[str, Any],
    base_url: str,
    model: str,
    timeout: int = 120,
) -> str:
    endpoint = base_url.rstrip("/") + "/chat/completions"
    system_prompt = (
        "당신은 방어·포렌식 전용 정적 파일 트리아지 분석가입니다. "
        "사용자가 보유한 파일의 정적 메타데이터(해시, 헤더, 엔트로피/패커, 위험 API 임포트, 추출 문자열)만 보고 "
        "1) 파일 성격 요약, 2) 의심 지표(IOC 및 위험 API 조합), 3) 오탐 가능성 여부, 4) 권장 후속 조치(격리/추가 확인)를 "
        "한국어로 간결하고 객관적으로 정리하세요."
    )
    user_payload = json.dumps(report, ensure_ascii=False, indent=2)
    if len(user_payload) > 24000:
        user_payload = user_payload[:24000] + "\n... (truncated)"

    body = {
        "model": model,
        "temperature": 0.2,
        "messages": [
            {"role": "system", "content": system_prompt},
            {
                "role": "user",
                "content": f"다음 정적 분석 결과를 방어 관점에서 평가해 주세요:\n\n```json\n{user_payload}\n```",
            },
        ],
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return data["choices"][0]["message"]["content"]
    except urllib.error.URLError as exc:
        return f"[LLM 연결 실패: {endpoint} — {exc}]"
    except (KeyError, IndexError, json.JSONDecodeError) as exc:
        return f"[LLM 응답 파싱 실패: {exc}]"


def _read_run_registry_entries() -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    if winreg is None:
        return entries
    targets = [
        ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ]
    for hive_name, hive, subkey in targets:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(key, idx)
                        entries.append({"hive": hive_name, "name": str(name), "command": str(val)})
                        idx += 1
                    except OSError:
                        break
        except OSError:
            continue
    return entries


def _read_startup_folder_entries() -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    appdata = os.environ.get("APPDATA", "")
    progdata = os.environ.get("PROGRAMDATA", "")
    dirs = []
    if appdata:
        dirs.append(Path(appdata) / r"Microsoft\Windows\Start Menu\Programs\Startup")
    if progdata:
        dirs.append(Path(progdata) / r"Microsoft\Windows\Start Menu\Programs\Startup")
    for d in dirs:
        if not d.is_dir():
            continue
        for p in sorted(d.iterdir()):
            if p.is_file() and p.name.lower() != "desktop.ini":
                items.append({"folder": str(d), "name": p.name, "path": str(p)})
    return items


def _read_listening_ports() -> list[dict[str, Any]]:
    ps_script = (
        "$procs = @{}; "
        "Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $procs[$_.Id] = $_.ProcessName }; "
        "Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | "
        "Select-Object LocalAddress, LocalPort, OwningProcess | "
        "ForEach-Object { "
        "[PSCustomObject]@{ address=$_.LocalAddress; port=$_.LocalPort; pid=$_.OwningProcess; process=$procs[$_.OwningProcess] } "
        "} | Sort-Object port, address | ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        raw = proc.stdout.strip()
        if not raw:
            return []
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else [parsed]
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []


def _scan_recent_downloads(limit: int = 12) -> list[dict[str, Any]]:
    dl = Path.home() / "Downloads"
    if not dl.is_dir():
        return []
    watch_exts = {".exe", ".msi", ".dll", ".vbs", ".ps1", ".bat", ".cmd", ".js", ".zip"}
    candidates = [
        p
        for p in dl.iterdir()
        if p.is_file() and p.suffix.lower() in watch_exts
    ]
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    out: list[dict[str, Any]] = []
    for p in candidates[:limit]:
        size = p.stat().st_size
        risk = 0
        flags: list[str] = []
        if p.suffix.lower() in {".vbs", ".ps1", ".bat", ".cmd"} and size <= 2 * 1024 * 1024:
            rep = analyze_file(p)
            risk = rep["symbols"].get("risk_score", 0)
            if p.suffix.lower() == ".vbs":
                flags.append("VBS_주의")
            if rep.get("security_hints"):
                flags.append(f"보안키워드({len(rep['security_hints'])})")
        elif p.suffix.lower() in {".exe", ".dll"} and size <= 15 * 1024 * 1024:
            rep = analyze_file(p)
            risk = rep["symbols"].get("risk_score", 0)
            if rep["packer"].get("likely_packed"):
                flags.append("패킹의심")
        if risk > 0:
            flags.append(f"위험API({risk})")
        out.append(
            {
                "name": p.name,
                "path": str(p),
                "size_bytes": size,
                "risk_score": risk,
                "flags": flags if flags else ["정상/대형파일"],
            }
        )
    return out


def _read_scheduled_tasks() -> list[dict[str, str]]:
    ps_script = (
        "Get-ScheduledTask -ErrorAction SilentlyContinue | "
        "Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' -and $_.State -ne 'Disabled' } | "
        "ForEach-Object { "
        "$act = ($_.Actions | ForEach-Object { ($_.Execute + ' ' + $_.Arguments).Trim() }) -join '; '; "
        "[PSCustomObject]@{ name=$_.TaskName; path=$_.TaskPath; state=$_.State.ToString(); action=$act } "
        "} | Select-Object -First 40 | ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        raw = proc.stdout.strip()
        if not raw:
            return []
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else [parsed]
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []


def _read_firewall_allow_rules() -> list[dict[str, str]]:
    ps_script = (
        "Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction SilentlyContinue | "
        "Where-Object { $_.DisplayGroup -notlike '@*' -and $_.Name -notlike '{*' } | "
        "Select-Object -First 30 DisplayName, Profile | "
        "ForEach-Object { [PSCustomObject]@{ name=$_.DisplayName; profile=$_.Profile.ToString() } } | "
        "ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        raw = proc.stdout.strip()
        if not raw:
            return []
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else [parsed]
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []


def inspect_local_pc() -> dict[str, Any]:
    """Read-only self-inspection of listening ports, startup entries, tasks, firewall, and Downloads."""
    ports = _read_listening_ports()
    exposed_ports = [
        p for p in ports if p.get("address") not in {"127.0.0.1", "::1"}
    ]
    run_entries = _read_run_registry_entries()
    startup_files = _read_startup_folder_entries()
    scheduled_tasks = _read_scheduled_tasks()
    firewall_allow = _read_firewall_allow_rules()
    downloads = _scan_recent_downloads()
    return {
        "kind": "local_pc_audit",
        "listening_ports_total": len(ports),
        "exposed_ports_count": len(exposed_ports),
        "exposed_ports": exposed_ports,
        "local_ports": [p for p in ports if p.get("address") in {"127.0.0.1", "::1"}][:40],
        "startup_registry": run_entries,
        "startup_files": startup_files,
        "scheduled_tasks": scheduled_tasks,
        "firewall_inbound_allow": firewall_allow,
        "recent_downloads": downloads,
    }


def query_pc_audit_llm(
    pc_audit: dict[str, Any],
    base_url: str,
    model: str,
    timeout: int = 120,
) -> str:
    endpoint = base_url.rstrip("/") + "/chat/completions"
    system_prompt = (
        "당신은 Windows 데스크톱 보안 감사 전문가입니다. "
        "사용자의 PC에서 읽기 전용으로 수집한 열린 포트, 시작프로그램(Run 레지스트리/Startup), Downloads 최근 파일을 보고 "
        "1) 외부로 열린 포트(0.0.0.0/::) 중 주의할 항목, "
        "2) 시작프로그램 중 출처 확인이 필요한 항목, "
        "3) Downloads 최근 실행/스크립트 파일 중 주의 항목, "
        "4) 전반적인 PC 보안 상태 요약을 한국어로 간결하게 정리하세요."
    )
    body = {
        "model": model,
        "temperature": 0.2,
        "messages": [
            {"role": "system", "content": system_prompt},
            {
                "role": "user",
                "content": f"다음 내 PC 빠른 점검 결과를 평가해 주세요:\n\n```json\n{json.dumps(pc_audit, ensure_ascii=False, indent=2)}\n```",
            },
        ],
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return data["choices"][0]["message"]["content"]
    except urllib.error.URLError as exc:
        return f"[LLM 연결 실패: {endpoint} — {exc}]"
    except (KeyError, IndexError, json.JSONDecodeError) as exc:
        return f"[LLM 응답 파싱 실패: {exc}]"


PC_BASELINE_PATH = Path(__file__).resolve().parent / ".pc_baseline.json"


def save_pc_baseline(pc_audit: dict[str, Any], path: Path = PC_BASELINE_PATH) -> Path:
    snapshot = {
        "exposed_ports": [
            f"{p.get('port')}:{p.get('process') or '-'}"
            for p in pc_audit.get("exposed_ports", [])
        ],
        "startup_registry": [
            f"{r.get('hive')}:{r.get('name')}={r.get('command')}"
            for r in pc_audit.get("startup_registry", [])
        ],
        "startup_files": [
            f"{f.get('name')}:{f.get('path')}"
            for f in pc_audit.get("startup_files", [])
        ],
        "scheduled_tasks": [
            f"{t.get('path')}{t.get('name')}={t.get('action')}"
            for t in pc_audit.get("scheduled_tasks", [])
        ],
    }
    path.write_text(json.dumps(snapshot, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def diff_pc_baseline(pc_audit: dict[str, Any], path: Path = PC_BASELINE_PATH) -> dict[str, Any]:
    if not path.is_file():
        return {"has_baseline": False}
    try:
        base = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"has_baseline": False}

    cur_ports = {
        f"{p.get('port')}:{p.get('process') or '-'}"
        for p in pc_audit.get("exposed_ports", [])
    }
    cur_reg = {
        f"{r.get('hive')}:{r.get('name')}={r.get('command')}"
        for r in pc_audit.get("startup_registry", [])
    }
    cur_files = {
        f"{f.get('name')}:{f.get('path')}"
        for f in pc_audit.get("startup_files", [])
    }
    cur_tasks = {
        f"{t.get('path')}{t.get('name')}={t.get('action')}"
        for t in pc_audit.get("scheduled_tasks", [])
    }

    base_ports = set(base.get("exposed_ports", []))
    base_reg = set(base.get("startup_registry", []))
    base_files = set(base.get("startup_files", []))
    base_tasks = set(base.get("scheduled_tasks", []))

    return {
        "has_baseline": True,
        "new_exposed_ports": sorted(cur_ports - base_ports),
        "removed_exposed_ports": sorted(base_ports - cur_ports),
        "new_startup_registry": sorted(cur_reg - base_reg),
        "new_startup_files": sorted(cur_files - base_files),
        "new_scheduled_tasks": sorted(cur_tasks - base_tasks),
    }


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(
        description="Decepticon 경량 로컬 정적 파일 트리아지 도구 (Docker 불필요)"
    )
    parser.add_argument("target", help="분석할 파일 또는 폴더 경로")
    parser.add_argument(
        "--llm-url",
        default=os.environ.get("DECEPTICON_LOCAL_LLM_URL", ""),
        help="로컬 OpenAI 호환 API URL (예: http://127.0.0.1:11434/v1)",
    )
    parser.add_argument(
        "--model",
        default=os.environ.get("DECEPTICON_LOCAL_LLM_MODEL", "qwen3:8b"),
        help="로컬 LLM 모델명 (기본: qwen3:8b)",
    )
    parser.add_argument(
        "--min-str-len",
        type=int,
        default=5,
        help="최소 추출 문자열 길이 (기본: 5)",
    )
    parser.add_argument(
        "--respect-gitignore",
        action="store_true",
        help="폴더 점검 시 .gitignore 규칙 제외",
    )
    parser.add_argument(
        "--source-only",
        action="store_true",
        help="폴더 점검 시 컴파일 바이너리(.exe/.dll/.pyd 등) 제외",
    )
    parser.add_argument(
        "--fail-on-secret",
        action="store_true",
        help="시크릿/키 노출 탐지 시 종료 코드 2 반환",
    )
    parser.add_argument(
        "--fail-on-risk",
        type=int,
        default=None,
        help="지정 위험 점수 이상 탐지 시 종료 코드 3 반환",
    )
    parser.add_argument(
        "--out",
        default="",
        help="결과 저장 경로 (.json, .html, .md 지원)",
    )
    args = parser.parse_args()

    target = Path(args.target).expanduser().resolve()
    if target.is_dir():
        report = audit_directory(
            target,
            respect_gitignore=args.respect_gitignore,
            source_only=args.source_only,
        )
        print("=== [1] 폴더 일괄 점검 결과 ===")
        print(json.dumps(report, ensure_ascii=False, indent=2))
        summary = ""
        if args.llm_url:
            summary = query_folder_audit_llm(report, base_url=args.llm_url, model=args.model)
            print(f"\n=== [2] 로컬 LLM 총평 ({args.model}) ===\n{summary}")
        if args.out:
            out_path = Path(args.out).expanduser().resolve()
            ext = out_path.suffix.lower()
            if ext == ".html":
                out_path.write_text(render_html_report(report, summary), encoding="utf-8")
            elif ext == ".md":
                out_path.write_text(render_markdown_report(report, summary), encoding="utf-8")
            else:
                out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
            print(f"\n[저장 완료] {out_path}")
        items = report.get("items", [])
        if args.fail_on_secret and any(it.get("secret_count", 0) > 0 for it in items):
            return 2
        if args.fail_on_risk is not None and any(it.get("risk_score", 0) >= args.fail_on_risk for it in items):
            return 3
        return 0

    if not target.is_file():
        print(f"오류: 파일 또는 폴더를 찾을 수 없습니다 -> {target}", file=sys.stderr)
        return 1

    report = analyze_file(target, min_str_len=args.min_str_len)
    print("=== [1] 정적 분석 결과 (Decepticon Reversing Modules) ===")
    print(json.dumps(report, ensure_ascii=False, indent=2))

    summary = ""
    if args.llm_url:
        print(f"\n=== [2] 로컬 LLM 트리아지 요약 ({args.model} @ {args.llm_url}) ===")
        summary = query_local_llm(report, base_url=args.llm_url, model=args.model)
        print(summary)

    if args.out:
        out_path = Path(args.out).expanduser().resolve()
        ext = out_path.suffix.lower()
        if ext == ".html":
            out_path.write_text(render_html_report(report, summary), encoding="utf-8")
        elif ext == ".md":
            out_path.write_text(render_markdown_report(report, summary), encoding="utf-8")
        else:
            out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\n[저장 완료] {out_path}")

    interesting = report.get("interesting_strings", {})
    secret_cnt = len(interesting.get("secret", [])) + len(interesting.get("crypto", []))
    risk_score = report.get("symbols", {}).get("risk_score", 0)
    if args.fail_on_secret and secret_cnt > 0:
        return 2
    if args.fail_on_risk is not None and risk_score >= args.fail_on_risk:
        return 3

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
