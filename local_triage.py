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
import pickletools
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Callable

from hash_integrity.fast_compare import (
    mark_fast_result,
    reuse_baseline_entry,
    validate_fast_target,
)
from hash_integrity.history import append_history
from hash_integrity.markdown import comparison_markdown
from hash_integrity.render import format_comparison
from web_report_search import (
    add_line_anchors,
    build_index_search_section,
    extract_part_search_entries,
    search_css_and_highlight_js,
)
from batch_inspection import inspect_batch_script, redact_sensitive_values
from source_inspection import inspect_python_source
from stage_status import (
    classify_stage_display_status,
    count_stage_display_statuses,
    format_pipeline_display,
    format_pipeline_status_line,
    format_stage_status_badge,
    is_unsupported_extension,
    is_unsupported_format_output,
)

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

TOOL_NAMES = ("capa", "floss", "yara")
ALL_PIPELINE_TOOLS = ("decepticon", "rea", "capa", "floss", "yara")
HTML_SPLIT_MAX_BYTES = 2 * 1024 * 1024
HTML_SPLIT_MAX_ITEMS = 300
SAFE_COPY_MAX_BYTES = 200 * 1024 * 1024
STATIC_ANALYSIS_MAX_BYTES = 64 * 1024 * 1024
TRUSTED_HASHES_PATH = _BASE_DIR / "logs" / "trusted_hashes.json"
TRUSTED_PUBLISHERS_PATH = _BASE_DIR / "logs" / "trusted_publishers.json"
RECENT_HISTORY_PATH = _BASE_DIR / "logs" / "recent_history.json"
_TOOL_REPOSITORY_NAMES = {
    "decepticon": ("decepticon", "decepticon-main"),
    "rea": ("rea", "rea-main"),
    "capa": ("capa", "capa-master"),
    "floss": ("floss", "flare-floss", "flare-floss-master"),
    "yara": ("yara", "yara-master"),
}
ANALYSIS_REPOSITORY_NAMES = tuple(_TOOL_REPOSITORY_NAMES)
_SKIP_REPOSITORY_SEARCH_DIRS = {
    ".git",
    ".venv",
    "build",
    "dist",
    "node_modules",
    "venv",
    "__pycache__",
}
_TOOL_COMMANDS = {
    "capa": ("capa", "capa.exe", "capa"),
    "floss": ("floss", "floss.exe", "floss"),
    "yara": ("yara", "yara.exe", "yara"),
}
_TOOL_TIMEOUT_SECONDS = 180
_CAPA_TIMEOUT_SECONDS = 600
HASH_BASELINE_FORMAT = "static-triage-hash-baseline"
HASH_BASELINE_VERSION = 4
HASH_BASELINE_SUPPORTED_VERSIONS = {1, 2, 3, HASH_BASELINE_VERSION}
HASH_CHECK_HISTORY_PATH = _BASE_DIR / "logs" / "hash_check_history.json"
HASH_CHECK_HISTORY_LIMIT = 500
HASH_ALGORITHMS = {
    "SHA-256": ("sha256", 64),
    "SHA-512": ("sha512", 128),
}


class AnalysisLimitError(ValueError):
    """A file exceeds the safe size limit for Decepticon analysis."""


def _static_analysis_limit(value: int | None) -> int:
    limit = STATIC_ANALYSIS_MAX_BYTES if value is None else value
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("Decepticon analysis limit must be a positive number of bytes.")
    return limit


def _static_analysis_limit_text(limit: int) -> str:
    mib = 1024 * 1024
    return f"{limit // mib} MiB" if limit % mib == 0 else f"{limit} bytes"


def discover_tool_repositories(
    search_root: str | Path | None = None,
) -> dict[str, str]:
    """Find the five analysis repositories beside the GUI or under a chosen folder."""
    names_to_tools = {
        repo_name: tool_name
        for tool_name, repo_names in _TOOL_REPOSITORY_NAMES.items()
        for repo_name in repo_names
    }
    found: dict[str, str] = {}

    def _record(path: Path) -> None:
        tool_name = names_to_tools.get(path.name.lower())
        if tool_name and tool_name not in found:
            found[tool_name] = str(path.resolve())

    if search_root is None or not str(search_root).strip():
        roots = (_BASE_DIR.parent, _BASE_DIR)
        for root in roots:
            _record(root)
            if not root.is_dir():
                continue
            for child in sorted(root.iterdir(), key=lambda item: item.name.lower()):
                if child.is_dir():
                    _record(child)
        return found

    root = Path(search_root).expanduser()
    if not root.is_dir():
        raise FileNotFoundError(f"Repository search folder not found: {root}")
    root = root.resolve()
    _record(root)

    for current, dirnames, _ in os.walk(root):
        current_path = Path(current)
        depth = len(current_path.relative_to(root).parts)
        dirnames[:] = sorted(
            (name for name in dirnames if name.lower() not in _SKIP_REPOSITORY_SEARCH_DIRS),
            key=str.lower,
        )
        for dirname in tuple(dirnames):
            child = current_path / dirname
            if child.name.lower() in names_to_tools:
                _record(child)
                dirnames.remove(dirname)
        if depth >= 6:
            dirnames.clear()
    return found


def configure_analysis_repositories(repository_dirs: dict[str, str | Path]) -> None:
    """Point the built-in Decepticon and REA integrations at discovered checkouts."""
    global REA_ENTRY, REVERSING_DIR

    rea_dir = repository_dirs.get("rea")
    rea_entry = Path(rea_dir) / "scripts" / "rea.mjs" if rea_dir else None
    REA_ENTRY = rea_entry if rea_entry and rea_entry.is_file() else _resolve_rea_entry()

    decepticon_dir = repository_dirs.get("decepticon")
    reversing_dir = (
        Path(decepticon_dir)
        / "packages"
        / "decepticon"
        / "decepticon"
        / "tools"
        / "reversing"
        if decepticon_dir
        else None
    )
    REVERSING_DIR = (
        reversing_dir
        if reversing_dir and (reversing_dir / "binary.py").is_file()
        else _resolve_reversing_dir()
    )


def default_yara_rules_path() -> str:
    """Return the managed YARA rules folder when it exists and contains rules."""
    rules_dir = _BASE_DIR / "managed_tools" / "yara-rules"
    if not rules_dir.is_dir():
        return ""
    has_rules = any(
        path.is_file() and path.suffix.lower() in {".yar", ".yara"}
        for path in rules_dir.rglob("*")
    )
    return str(rules_dir) if has_rules else ""


def discover_tool_executables(
    search_root: str | Path | None = None,
    repository_dirs: dict[str, str | Path] | None = None,
) -> dict[str, str]:
    """Find configured tools, PATH installations, or local build outputs."""
    discovered_repositories = discover_tool_repositories(search_root)
    discovered_repositories.update(repository_dirs or {})
    project_dirs = {
        name: Path(discovered_repositories.get(name, _BASE_DIR.parent / default_dir))
        for name, default_dir in (
            ("capa", "capa-master"),
            ("floss", "flare-floss-master"),
            ("yara", "yara-master"),
        )
    }
    candidates_by_tool = {
        "capa": (
            Path("dist") / "capa.exe",
            Path(".venv") / "Scripts" / "capa.exe",
            Path("venv") / "Scripts" / "capa.exe",
            Path("Scripts") / "capa.exe",
            Path("capa.exe"),
        ),
        "floss": (
            Path("dist") / "floss.exe",
            Path(".venv") / "Scripts" / "floss.exe",
            Path("venv") / "Scripts" / "floss.exe",
            Path("Scripts") / "floss.exe",
            Path("floss.exe"),
        ),
        "yara": (
            Path("yara.exe"),
            Path("build") / "yara.exe",
            Path("windows") / "x64" / "Release" / "yara.exe",
            Path("windows") / "vs2019" / "x64" / "Release" / "yara.exe",
            Path("windows") / "vs2022" / "x64" / "Release" / "yara.exe",
            Path("windows") / "vs2019" / "yara" / "x64" / "Release" / "yara.exe",
            Path("windows") / "vs2022" / "yara" / "x64" / "Release" / "yara.exe",
        ),
    }
    managed_candidates = {
        "capa": (_BASE_DIR / "managed_tools" / "capa" / "capa.exe",),
        "floss": (
            _BASE_DIR / "managed_tools" / "floss_venv" / "Scripts" / "floss.exe",
            _BASE_DIR / "managed_tools" / "floss_venv" / "Scripts" / "python.exe",
            _BASE_DIR / "managed_tools" / "floss" / "floss.exe",
        ),
        "yara": (
            _BASE_DIR / "managed_tools" / "yara" / "yara64.exe",
            _BASE_DIR / "managed_tools" / "yara" / "yara.exe",
        ),
    }
    discovered: dict[str, str] = {}
    for name, (env_key, *commands) in _TOOL_COMMANDS.items():
        configured = os.environ.get(f"{env_key.upper()}_EXE", "").strip()
        configured_path = Path(configured).expanduser() if configured else None
        if configured_path and configured_path.is_file():
            discovered[name] = str(configured_path.resolve())
            continue
        on_path = shutil.which(commands[0])
        if on_path:
            discovered[name] = str(Path(on_path).resolve())
            continue
        for relative in candidates_by_tool[name]:
            candidate = project_dirs[name] / relative
            if candidate.is_file():
                discovered[name] = str(candidate.resolve())
                break
        if name in discovered:
            continue
        for candidate in managed_candidates[name]:
            if candidate.is_file():
                discovered[name] = str(candidate.resolve())
                break
    return discovered


def _resolve_tool_executable(name: str, configured_path: str) -> Path | None:
    if name not in _TOOL_COMMANDS:
        raise ValueError(f"Unknown analysis tool: {name}")
    raw_path = configured_path.strip()
    if raw_path:
        candidate = Path(raw_path).expanduser()
        return candidate.resolve() if candidate.is_file() else None
    discovered = discover_tool_executables(None, None).get(name)
    return Path(discovered) if discovered else None


def _tool_command_prefix(name: str, executable: Path) -> list[str]:
    if name == "floss" and executable.stem.lower().startswith("python"):
        return [str(executable), "-m", "floss"]
    return [str(executable)]


def _tool_version(executable: Path, name: str = "") -> tuple[str, str]:
    try:
        proc = subprocess.run(
            [*_tool_command_prefix(name, executable), "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return "", str(exc)
    version = (proc.stdout or proc.stderr).strip()
    if proc.returncode != 0:
        return version, f"version command exited with code {proc.returncode}"
    return version, ""


def _terminate_process_tree(proc: subprocess.Popen[str]) -> None:
    """Terminate a subprocess and any child processes it spawned."""
    if os.name == "nt" and proc.poll() is None:
        try:
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.SubprocessError):
            pass
    if proc.poll() is None:
        try:
            proc.terminate()
        except OSError:
            pass
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass


def _run_subprocess_cancellable(
    args: list[str],
    *,
    timeout: int | None,
    cwd: str | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[int | None, str, str, str]:
    """Run subprocess with optional cancellation via Popen."""
    effective_timeout = None if (timeout is None or timeout <= 0) else timeout
    if cancel_event is None:
        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=effective_timeout,
                cwd=cwd,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            return proc.returncode, proc.stdout, proc.stderr, ""
        except subprocess.TimeoutExpired as exc:
            stderr = (
                exc.stderr.decode(errors="replace")
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or "")
            )
            return None, "", stderr, "timeout"
        except OSError as exc:
            return None, "", str(exc), "error"

    if cancel_event.is_set():
        return None, "", "", "cancelled"

    try:
        proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=cwd,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError as exc:
        return None, "", str(exc), "error"

    deadline = None if effective_timeout is None else time.monotonic() + effective_timeout
    while True:
        remaining = None if deadline is None else deadline - time.monotonic()
        if (cancel_event is not None and cancel_event.is_set()) or (
            remaining is not None and remaining <= 0
        ):
            reason = "cancelled" if (cancel_event is not None and cancel_event.is_set()) else "timeout"
            _terminate_process_tree(proc)
            try:
                proc.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except OSError:
                    pass
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
            return None, "", "", reason
        try:
            step_timeout = 0.1 if remaining is None else min(0.1, remaining)
            stdout, stderr = proc.communicate(timeout=step_timeout)
            return proc.returncode, stdout or "", stderr or "", ""
        except subprocess.TimeoutExpired:
            continue


def _execute_extension_tool(
    name: str,
    target: Path,
    executable_path: str,
    yara_rules_path: str,
    cancel_event: threading.Event | None = None,
    timeout_seconds: int | None = None,
) -> dict[str, Any]:
    if name not in _TOOL_COMMANDS:
        raise ValueError(f"Unknown analysis tool: {name}")

    result: dict[str, Any] = {
        "status": "not_configured",
        "executable": "",
        "version": "",
        "summary": "",
    }
    executable = _resolve_tool_executable(name, executable_path)
    if executable is None:
        result["summary"] = (
            f"Executable not found. Configure a valid {name} executable path."
            if executable_path.strip()
            else f"{name} executable not found. Configure its path or add it to PATH."
        )
        return result
    result["executable"] = str(executable)

    version, version_error = _tool_version(executable, name) if name == "floss" else _tool_version(executable)
    if version:
        result["version"] = version
    if version_error:
        result["version_error"] = version_error

    target_path = str(target.resolve())
    if name == "capa":
        args = [str(executable), "--json", target_path]
    elif name == "floss":
        args = [*_tool_command_prefix("floss", executable), "--quiet", "--json", target_path]
    else:
        raw_rules = yara_rules_path.strip() or default_yara_rules_path()
        rules_dir = Path(raw_rules).expanduser() if raw_rules else None
        if rules_dir is None or not rules_dir.is_dir():
            result["summary"] = "YARA rules folder is not configured or does not exist."
            return result
        rule_files = sorted(
            (
                path.resolve()
                for path in rules_dir.rglob("*")
                if path.is_file() and path.suffix.lower() in {".yar", ".yara"}
            ),
            key=lambda path: str(path).lower(),
        )
        if not rule_files:
            result["summary"] = f"No .yar or .yara rule files found in {rules_dir}."
            return result
        result["rule_files"] = [str(path) for path in rule_files]
        args = [str(executable)]
        args.extend(str(path) for path in rule_files)
        args.append(target_path)

    if cancel_event is not None and cancel_event.is_set():
        result["status"] = "cancelled"
        result["summary"] = "Cancelled by user."
        return result

    if timeout_seconds is not None and timeout_seconds <= 0:
        tool_timeout: int | None = None
    elif timeout_seconds is not None and timeout_seconds >= 1:
        tool_timeout = int(timeout_seconds)
    else:
        tool_timeout = _CAPA_TIMEOUT_SECONDS if name == "capa" else _TOOL_TIMEOUT_SECONDS
    returncode, raw_stdout, raw_stderr, err_kind = _run_subprocess_cancellable(
        args,
        timeout=tool_timeout,
        cwd=str(rules_dir.resolve()) if name == "yara" and rules_dir is not None else None,
        cancel_event=cancel_event,
    )
    if err_kind == "cancelled":
        result["status"] = "cancelled"
        result["summary"] = "Cancelled by user."
        return result
    if err_kind == "timeout":
        result["status"] = "timeout"
        result["summary"] = f"Analysis exceeded {tool_timeout} seconds."
        if raw_stderr.strip():
            result["stderr"] = raw_stderr.strip()
        return result
    if err_kind == "error" or returncode is None:
        result["status"] = "error"
        result["summary"] = raw_stderr.strip() or "Failed to run tool."
        return result

    stdout = raw_stdout.strip()
    stderr = raw_stderr.strip()
    if stderr:
        result["stderr"] = stderr
    if returncode != 0:
        result["returncode"] = returncode
        if is_unsupported_format_output(name, stderr, stdout):
            result["status"] = "not_applicable"
            result["summary"] = (
                "Not applicable: unsupported file format for this tool."
            )
            if stdout:
                result["output"] = stdout
            return result
        result["status"] = "error"
        result["summary"] = stderr or f"Tool exited with code {returncode}."
        if stdout:
            result["output"] = stdout
        return result

    result["status"] = "ok"
    result["returncode"] = returncode
    if name in {"capa", "floss"}:
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError as exc:
            result["status"] = "error"
            result["summary"] = f"Could not parse {name} JSON output: {exc}"
            result["output"] = stdout
            return result
        result["output"] = parsed
        if name == "capa":
            rule_matches = parsed.get("rules", {}) if isinstance(parsed, dict) else {}
            result["summary"] = f"Completed; {len(rule_matches)} capability rule(s) matched."
        else:
            result["summary"] = "Completed; extracted strings are available in the tool results."
    else:
        matches = [line for line in stdout.splitlines() if line.strip()]
        result["output"] = matches
        result["summary"] = f"Completed; {len(matches)} YARA rule match(es)."
    return result


def _run_extension_tool(
    name: str,
    target: Path,
    executable_path: str,
    yara_rules_path: str,
    cancel_event: threading.Event | None = None,
    timeout_seconds: int | None = None,
) -> dict[str, Any]:
    started = time.perf_counter()
    kwargs: dict[str, Any] = {}
    if cancel_event is not None:
        kwargs["cancel_event"] = cancel_event
    if timeout_seconds is not None:
        kwargs["timeout_seconds"] = timeout_seconds
    result = _execute_extension_tool(name, target, executable_path, yara_rules_path, **kwargs)
    result["duration_seconds"] = round(time.perf_counter() - started, 3)
    return result


def run_extension_tools(
    target: Path,
    selected_tools: list[str],
    executable_paths: dict[str, str],
    yara_rules_path: str,
    progress_callback: Callable[[str, int, int], None] | None = None,
    cancel_event: threading.Event | None = None,
    capa_timeout_seconds: int | None = None,
    tool_timeout_seconds: int | None = None,
) -> dict[str, Any]:
    """Run selected static-analysis CLIs sequentially and retain structured results."""
    if not target.is_file():
        raise FileNotFoundError(f"Analysis target not found: {target}")
    if not selected_tools:
        raise ValueError("Select at least one extension tool.")
    if any(name not in TOOL_NAMES for name in selected_tools):
        unknown = [name for name in selected_tools if name not in TOOL_NAMES]
        raise ValueError(f"Unknown analysis tools: {', '.join(unknown)}")

    results: dict[str, Any] = {}
    for index, name in enumerate(selected_tools, start=1):
        if cancel_event is not None and cancel_event.is_set():
            results[name] = {
                "status": "cancelled",
                "executable": "",
                "version": "",
                "summary": "Cancelled by user.",
                "duration_seconds": 0.0,
            }
            continue
        if progress_callback:
            progress_callback(name, index, len(selected_tools))
        override_timeout = capa_timeout_seconds if name == "capa" else tool_timeout_seconds
        tool_kwargs: dict[str, Any] = {}
        if cancel_event is not None:
            tool_kwargs["cancel_event"] = cancel_event
        if override_timeout is not None:
            tool_kwargs["timeout_seconds"] = override_timeout
        results[name] = _run_extension_tool(
            name,
            target,
            executable_paths.get(name, ""),
            yara_rules_path,
            **tool_kwargs,
        )
    return {"file": str(target), "tools": results}


_PE_OVERLAY_EXTRACT_THRESHOLD_BYTES = 16 * 1024 * 1024
_PE_CORE_MAX_BYTES = 64 * 1024 * 1024
MODEL_EXTENSIONS = {
    ".gguf",
    ".safetensors",
    ".pt",
    ".pth",
    ".ckpt",
    ".pkl",
    ".joblib",
    ".onnx",
}
PYTHON_SOURCE_EXTENSIONS = {".py"}
BATCH_EXTENSIONS = {".bat", ".cmd"}
SCRIPT_EXTENSIONS = {
    ".py",
    ".bat",
    ".cmd",
    ".ps1",
    ".psm1",
    ".psd1",
    ".js",
    ".mjs",
    ".cjs",
    ".vbs",
    ".wsf",
    ".sh",
    ".bash",
    ".zsh",
}
NON_PE_EXTENSIONS = SCRIPT_EXTENSIONS | MODEL_EXTENSIONS
NON_PE_UNSUPPORTED_TOOLS = {"rea", "capa", "floss"}
_DANGEROUS_PICKLE_MODULES = {
    "os",
    "posix",
    "nt",
    "subprocess",
    "pty",
    "commands",
    "webbrowser",
    "socket",
    "marshal",
    "ctypes",
    "importlib",
}
_DANGEROUS_PICKLE_NAMES = {
    "system",
    "popen",
    "exec",
    "eval",
    "compile",
    "__import__",
    "Popen",
    "run",
    "call",
    "check_output",
    "CodeType",
}


def _scan_pickle_bytes_static(data: bytes, source_name: str) -> list[dict[str, Any]]:
    """Inspect pickle opcodes without deserializing or executing any objects."""
    dangerous: list[dict[str, Any]] = []
    stack: list[str] = []
    try:
        for opcode, arg, pos in pickletools.genops(data):
            name = opcode.name
            if name in {"SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "STRING", "BINSTRING"}:
                stack.append(str(arg or ""))
                if len(stack) > 8:
                    stack.pop(0)
            elif name == "GLOBAL":
                text = str(arg or "")
                mod, _, sym = text.partition(" ")
                if not sym:
                    mod, _, sym = text.partition("\n")
                if mod in _DANGEROUS_PICKLE_MODULES or sym in _DANGEROUS_PICKLE_NAMES or (
                    mod == "builtins" and sym in {"eval", "exec", "compile", "__import__", "open"}
                ):
                    dangerous.append(
                        {"source": source_name, "pos": pos, "opcode": name, "target": f"{mod}.{sym}"}
                    )
            elif name == "STACK_GLOBAL":
                sym = stack[-1] if len(stack) >= 1 else ""
                mod = stack[-2] if len(stack) >= 2 else ""
                if mod in _DANGEROUS_PICKLE_MODULES or sym in _DANGEROUS_PICKLE_NAMES or (
                    mod == "builtins" and sym in {"eval", "exec", "compile", "__import__", "open"}
                ):
                    dangerous.append(
                        {"source": source_name, "pos": pos, "opcode": name, "target": f"{mod}.{sym}"}
                    )
            elif name in {"INST", "OBJ"} and arg:
                text = str(arg)
                mod = text.split()[0] if text.split() else ""
                if mod in _DANGEROUS_PICKLE_MODULES:
                    dangerous.append(
                        {"source": source_name, "pos": pos, "opcode": name, "target": text}
                    )
    except Exception:
        # Truncated or non-standard trailing bytes after pickle stream are ignored safely.
        pass
    return dangerous


def inspect_ai_model_file(target: Path) -> dict[str, Any]:
    """Safely inspect AI model files (.gguf/.safetensors/.pt/.pkl/.onnx) without loading/deserializing."""
    ext = target.suffix.lower()
    size = target.stat().st_size
    res: dict[str, Any] = {
        "format": ext.lstrip(".") or "unknown",
        "size_bytes": size,
        "safe_to_load": None,
        "risk_level": "low",
        "findings": [],
        "dangerous_opcodes": [],
        "metadata": {},
    }

    if ext == ".safetensors":
        res["format"] = "safetensors"
        try:
            with target.open("rb") as f:
                hdr_len_raw = f.read(8)
                if len(hdr_len_raw) < 8:
                    res["risk_level"] = "medium"
                    res["findings"].append("Safetensors 헤더가 8바이트 미만으로 손상되었습니다.")
                    return res
                hdr_len = struct.unpack("<Q", hdr_len_raw)[0]
                if hdr_len > 100 * 1024 * 1024 or 8 + hdr_len > size:
                    res["risk_level"] = "high"
                    res["safe_to_load"] = False
                    res["findings"].append(f"비정상적인 Safetensors 헤더 길이({hdr_len:,} bytes) — DoS/손상 위험.")
                    return res
                header = json.loads(f.read(hdr_len).decode("utf-8"))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            res["risk_level"] = "medium"
            res["findings"].append(f"Safetensors 헤더 파싱 실패: {exc}")
            return res
        meta = header.get("__metadata__") if isinstance(header, dict) else {}
        tensor_count = sum(1 for k in header if k != "__metadata__") if isinstance(header, dict) else 0
        res["safe_to_load"] = True
        res["metadata"] = {
            "header_bytes": hdr_len,
            "tensor_count": tensor_count,
            "metadata_keys": sorted(meta.keys())[:20] if isinstance(meta, dict) else [],
        }
        res["findings"].append(f"Safetensors 안전 포맷 확인(코드 역직렬화 없음): 텐서 {tensor_count}개.")
        return res

    if ext == ".gguf":
        res["format"] = "gguf"
        try:
            with target.open("rb") as f:
                head = f.read(min(size, 256 * 1024))
        except OSError as exc:
            res["risk_level"] = "medium"
            res["findings"].append(f"GGUF 읽기 실패: {exc}")
            return res
        if len(head) < 24 or head[:4] != b"GGUF":
            res["risk_level"] = "medium"
            res["findings"].append("유효한 GGUF 매직 바이트(GGUF)가 아닙니다.")
            return res
        version, tensor_count, kv_count = struct.unpack_from("<IQQ", head, 4)
        res["safe_to_load"] = True
        res["metadata"] = {
            "gguf_version": version,
            "tensor_count": tensor_count,
            "kv_count": kv_count,
        }
        res["findings"].append(
            f"GGUF v{version} 헤더 확인(텐서 {tensor_count}개, 메타 항목 {kv_count}개)."
        )
        head_text = head.decode("utf-8", errors="ignore")
        if any(tok in head_text for tok in ("__import__", "os.system", "subprocess.Popen")):
            res["risk_level"] = "high"
            res["safe_to_load"] = False
            res["findings"].append("GGUF 메타데이터 영역에서 의심스러운 코드 실행 문자열이 발견되었습니다.")
        elif "tokenizer.chat_template" in head_text:
            res["findings"].append("tokenizer.chat_template 포함(Jinja 템플릿 사용 모델).")
        return res

    if ext in {".pt", ".pth", ".ckpt", ".pkl", ".joblib"}:
        dangerous: list[dict[str, Any]] = []
        pkl_sources = 0
        if zipfile.is_zipfile(target):
            res["format"] = "pytorch_zip_pickle"
            try:
                with zipfile.ZipFile(target, "r") as zf:
                    pkl_names = [n for n in zf.namelist() if n.endswith(".pkl")]
                    res["metadata"]["pickle_entries"] = pkl_names[:20]
                    for pname in pkl_names:
                        info = zf.getinfo(pname)
                        if info.file_size > 16 * 1024 * 1024:
                            res["findings"].append(f"대용량 pickle 엔트리({pname}, {info.file_size:,} bytes) 앞 16 MiB만 스캔.")
                        with zf.open(pname, "r") as pf:
                            raw = pf.read(16 * 1024 * 1024)
                        pkl_sources += 1
                        dangerous.extend(_scan_pickle_bytes_static(raw, pname))
            except (OSError, zipfile.BadZipFile) as exc:
                res["risk_level"] = "medium"
                res["findings"].append(f"ZIP 기반 PyTorch 아카이브 검사 실패: {exc}")
                return res
        else:
            res["format"] = "pickle"
            try:
                with target.open("rb") as f:
                    raw = f.read(min(size, 16 * 1024 * 1024))
                pkl_sources = 1
                dangerous.extend(_scan_pickle_bytes_static(raw, target.name))
            except OSError as exc:
                res["risk_level"] = "medium"
                res["findings"].append(f"Pickle 파일 읽기 실패: {exc}")
                return res

        res["dangerous_opcodes"] = dangerous[:50]
        if dangerous:
            res["risk_level"] = "high"
            res["safe_to_load"] = False
            targets = ", ".join(sorted({d["target"] for d in dangerous})[:8])
            res["findings"].append(
                f"[위험] 역직렬화 시 임의 코드 실행 가능한 Pickle Opcode {len(dangerous)}건 탐지: {targets}"
            )
        else:
            res["safe_to_load"] = True
            res["findings"].append(
                f"Pickle Opcode 정적 스캔 완료({pkl_sources}개 스트림): 고위험 시스템 호출 Opcode 미탐지."
            )
        return res

    if ext == ".onnx":
        res["format"] = "onnx"
        try:
            with target.open("rb") as f:
                head = f.read(min(size, 2 * 1024 * 1024))
        except OSError as exc:
            res["risk_level"] = "medium"
            res["findings"].append(f"ONNX 읽기 실패: {exc}")
            return res
        txt = head.decode("utf-8", errors="ignore")
        if "../" in txt or "..\\" in txt:
            res["risk_level"] = "high"
            res["safe_to_load"] = False
            res["findings"].append("[주의] ONNX 헤더/외부 데이터 경로에 상위 디렉터리 탈출(../) 패턴이 감지되었습니다.")
        else:
            res["safe_to_load"] = True
            res["findings"].append("ONNX 헤더 스캔 완료: 경로 탈출 패턴 미탐지.")
        return res

    return res


def _extract_pe_core_with_overlay(
    target: Path,
    file_size: int,
    temp_dir: Path,
) -> tuple[Path, dict[str, int]] | None:
    """For large PE files with an overlay (e.g. installers), extract the PE core up to section end."""
    if file_size <= _PE_OVERLAY_EXTRACT_THRESHOLD_BYTES or not target.is_file():
        return None
    try:
        with target.open("rb") as handle:
            dos = handle.read(64)
            if len(dos) < 64 or dos[:2] != b"MZ":
                return None
            pe_off = struct.unpack_from("<I", dos, 60)[0]
            if pe_off + 24 > file_size:
                return None
            handle.seek(pe_off)
            pe_hdr = handle.read(24)
            if len(pe_hdr) < 24 or pe_hdr[:4] != b"PE\x00\x00":
                return None
            nsec = struct.unpack_from("<H", pe_hdr, 6)[0]
            opt_size = struct.unpack_from("<H", pe_hdr, 20)[0]
            if nsec == 0 or opt_size < 96:
                return None
            opt_header = handle.read(opt_size)
            if len(opt_header) < opt_size:
                return None
            magic = struct.unpack_from("<H", opt_header, 0)[0]
            if magic not in (0x10B, 0x20B):
                return None
            sec_table = handle.read(nsec * 40)
            if len(sec_table) < nsec * 40:
                return None
            pe_end = pe_off + 24 + opt_size + nsec * 40
            for idx in range(nsec):
                _vsize, _vaddr, rsize, roff = struct.unpack_from("<IIII", sec_table, idx * 40 + 8)
                if rsize > 0 and roff > 0:
                    pe_end = max(pe_end, roff + rsize)
            if pe_end <= 0 or pe_end >= file_size or pe_end > _PE_CORE_MAX_BYTES:
                return None

            handle.seek(0)
            core_bytes = bytearray(handle.read(pe_end))
    except OSError:
        return None

    if len(core_bytes) != pe_end:
        return None

    # Clear Security DataDirectory entry (index 4) if it points into the stripped overlay.
    dd_rel = 112 if magic == 0x20B else 96
    if opt_size >= dd_rel + 40:
        cert_dd_off = pe_off + 24 + dd_rel + 4 * 8
        cert_off, cert_size = struct.unpack_from("<II", core_bytes, cert_dd_off)
        if cert_off >= pe_end or (cert_off > 0 and cert_off + cert_size > pe_end):
            struct.pack_into("<II", core_bytes, cert_dd_off, 0, 0)

    core_path = temp_dir / f"{target.stem}_pe_core{target.suffix}"
    core_path.write_bytes(core_bytes)
    return core_path, {
        "original_size_bytes": file_size,
        "pe_core_size_bytes": pe_end,
        "overlay_size_bytes": file_size - pe_end,
    }


def _inspect_windows_authenticode(target: Path) -> dict[str, Any] | None:
    """Query Windows Authenticode signature for PE files when REA cannot parse large overlays."""
    if os.name != "nt" or not target.is_file():
        return None
    ps_script = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$sig = Get-AuthenticodeSignature -LiteralPath $env:TRIAGE_AUTH_TARGET; "
        "$cert = $sig.SignerCertificate; "
        "[PSCustomObject]@{"
        "Status = [string]$sig.Status; "
        "StatusMessage = [string]$sig.StatusMessage; "
        "Subject = if ($cert) { [string]$cert.Subject } else { '' }; "
        "Issuer = if ($cert) { [string]$cert.Issuer } else { '' }; "
        "Thumbprint = if ($cert) { [string]$cert.Thumbprint } else { '' }; "
        "NotBefore = if ($cert) { $cert.NotBefore.ToString('o') } else { '' }; "
        "NotAfter = if ($cert) { $cert.NotAfter.ToString('o') } else { '' }"
        "} | ConvertTo-Json -Compress"
    )
    env = dict(os.environ)
    env["TRIAGE_AUTH_TARGET"] = str(target)
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            env=env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        data = json.loads(proc.stdout.strip())
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict) or data.get("Status") != "Valid":
        return None
    return data


def run_selected_pipeline(
    target: Path,
    enabled_tools: list[str] | tuple[str, ...],
    executable_paths: dict[str, str],
    yara_rules_path: str,
    progress_callback: Callable[[str, int, int], None] | None = None,
    cancel_event: threading.Event | None = None,
    use_safe_copy: bool = True,
    max_analysis_bytes: int | None = None,
    capa_timeout_seconds: int | None = None,
    tool_timeout_seconds: int | None = None,
) -> dict[str, Any]:
    """Run enabled tools from the 5-tool pipeline in fixed order, recording skipped/cancelled stages."""
    analysis_limit = _static_analysis_limit(max_analysis_bytes)
    if not target.is_file():
        raise FileNotFoundError(f"Analysis target not found: {target}")

    enabled_set = [name for name in ALL_PIPELINE_TOOLS if name in set(enabled_tools)]
    if not enabled_set:
        raise ValueError("Select at least one analysis tool.")

    stages: list[dict[str, Any]] = []
    started = time.perf_counter()
    analyzed_at = time.strftime("%Y-%m-%d %H:%M:%S")
    target_suffix = target.suffix.lower()
    skipped_for_format = (
        NON_PE_UNSUPPORTED_TOOLS
        if is_unsupported_extension(target_suffix, NON_PE_EXTENSIONS)
        else set()
    )
    total_active = sum(name not in skipped_for_format for name in enabled_set)
    active_step = 0
    file_hashes: dict[str, str] = {}
    try:
        file_hashes, file_size, file_mtime_ns = _hash_file_digests(
            target, cancel_event
        )
        file_sha256 = file_hashes["SHA-256"]
        file_sha512 = file_hashes["SHA-512"]
    except InterruptedError:
        target_stat = target.stat()
        file_sha256 = ""
        file_sha512 = ""
        file_size = target_stat.st_size
        file_mtime_ns = target_stat.st_mtime_ns

    should_copy = (
        not (cancel_event is not None and cancel_event.is_set())
        and use_safe_copy
        and file_size <= SAFE_COPY_MAX_BYTES
        and target.suffix.lower() not in {".js", ".mjs", ".cjs", ".asar"}
    )

    temp_ctx: tempfile.TemporaryDirectory[str] | None = None
    pe_core_ctx: tempfile.TemporaryDirectory[str] | None = None
    work_target = target
    analysis_mode = "read_only_direct"
    if should_copy:
        try:
            temp_ctx = tempfile.TemporaryDirectory(prefix="triage-copy-")
            copied = Path(temp_ctx.name) / target.name
            shutil.copy2(target, copied)
        except OSError:
            if temp_ctx is not None:
                temp_ctx.cleanup()
            raise
        else:
            try:
                copied_hashes, copied_size, _ = _hash_file_digests(copied, cancel_event)
                if copied_hashes != file_hashes or copied_size != file_size:
                    raise OSError("File changed between hashing and safe copy.")
            except (OSError, InterruptedError):
                temp_ctx.cleanup()
                raise
            work_target = copied
            analysis_mode = "safe_copy"

    pe_core_path: Path | None = None
    pe_overlay_info: dict[str, int] | None = None
    if not (cancel_event is not None and cancel_event.is_set()):
        pe_core_ctx = tempfile.TemporaryDirectory(prefix="triage-pe-core-")
        extracted = _extract_pe_core_with_overlay(
            work_target, file_size, Path(pe_core_ctx.name)
        )
        if extracted is not None:
            pe_core_path, pe_overlay_info = extracted
        else:
            pe_core_ctx.cleanup()
            pe_core_ctx = None

    pe_target = pe_core_path if pe_core_path is not None else work_target
    pe_size = pe_overlay_info["pe_core_size_bytes"] if pe_overlay_info is not None else file_size

    source_inspection: dict[str, Any] | None = None
    if target_suffix in PYTHON_SOURCE_EXTENSIONS:
        if cancel_event is not None and cancel_event.is_set():
            source_inspection = {
                "status": "cancelled",
                "format": "python",
                "findings": [],
                "error": "Cancelled by user.",
            }
        else:
            source_inspection = inspect_python_source(
                work_target,
                max_bytes=analysis_limit,
            )

    batch_inspection: dict[str, Any] | None = None
    if target_suffix in BATCH_EXTENSIONS:
        if cancel_event is not None and cancel_event.is_set():
            batch_inspection = {
                "status": "cancelled",
                "format": "batch",
                "findings": [],
                "error": "Cancelled by user.",
            }
        else:
            batch_inspection = inspect_batch_script(
                work_target,
                max_bytes=analysis_limit,
            )

    model_inspection: dict[str, Any] | None = None
    if (
        not (cancel_event is not None and cancel_event.is_set())
        and target_suffix in MODEL_EXTENSIONS
    ):
        model_inspection = inspect_ai_model_file(work_target)

    report: dict[str, Any] = {
        "file": str(target),
        "analyzed_at": analyzed_at,
        "size_bytes": file_size,
        "mtime_ns": file_mtime_ns,
        "hash_algorithm": "SHA-256",
        "hash_algorithms": ["SHA-256", "SHA-512"],
        "sha256": file_sha256,
        "sha512": file_sha512,
        "analysis_mode": analysis_mode,
    }
    if pe_overlay_info is not None:
        report["pe_overlay"] = pe_overlay_info
    if model_inspection is not None:
        report["model_inspection"] = model_inspection
    if source_inspection is not None:
        report["source_inspection"] = source_inspection
    if batch_inspection is not None:
        report["batch_inspection"] = batch_inspection
    rea_data: dict[str, Any] = {"available": False, "status": "skipped", "reason": "Skipped (disabled in Control Panel)"}
    tools: dict[str, Any] = {}

    if source_inspection is not None:
        source_status = source_inspection["status"]
        source_count = source_inspection.get("finding_count", 0)
        stages.append({
            "name": "python_source",
            "status": source_status,
            "duration_seconds": 0.0,
            "summary": (
                f"{source_count} static finding(s)"
                if source_status == "ok"
                else str(source_inspection.get("error", source_status))
            ),
        })
    if batch_inspection is not None:
        batch_status = batch_inspection["status"]
        batch_count = batch_inspection.get("finding_count", 0)
        stages.append({
            "name": "batch_script",
            "status": batch_status,
            "duration_seconds": 0.0,
            "summary": (
                f"{batch_count} static indicator(s)"
                if batch_status == "ok"
                else str(batch_inspection.get("error", batch_status))
            ),
        })
    if model_inspection is not None:
        stages.append({
            "name": "model_inspection",
            "status": "ok",
            "duration_seconds": 0.0,
            "summary": "; ".join(model_inspection.get("findings") or []),
        })

    try:
        # 1) Decepticon
        if "decepticon" not in enabled_set:
            stages.append({
                "name": "decepticon",
                "status": "skipped",
                "duration_seconds": 0.0,
                "summary": "Skipped (disabled in Control Panel)",
            })
        elif cancel_event is not None and cancel_event.is_set():
            stages.append({
                "name": "decepticon",
                "status": "cancelled",
                "duration_seconds": 0.0,
                "summary": "Cancelled by user.",
            })
        elif pe_size > analysis_limit:
            stages.append({
                "name": "decepticon",
                "status": "limited",
                "duration_seconds": 0.0,
                "summary": f"Skipped: file exceeds the {_static_analysis_limit_text(analysis_limit)} Decepticon analysis limit.",
            })
        else:
            active_step += 1
            if progress_callback:
                progress_callback("decepticon", active_step, total_active)
            stage_started = time.perf_counter()
            report = analyze_file(
                pe_target,
                cancel_event=cancel_event,
                hash_result=(file_sha256, pe_size, file_mtime_ns),
                hash_results=(file_sha256, file_sha512, pe_size, file_mtime_ns),
                max_analysis_bytes=analysis_limit,
            )
            report["file"] = str(target)
            report["analyzed_at"] = analyzed_at
            report["size_bytes"] = file_size
            report["mtime_ns"] = file_mtime_ns
            report["hash_algorithm"] = "SHA-256"
            report["hash_algorithms"] = ["SHA-256", "SHA-512"]
            report["sha256"] = file_sha256
            report["sha512"] = file_sha512
            report["analysis_mode"] = analysis_mode
            if source_inspection is not None:
                report["source_inspection"] = source_inspection
            if batch_inspection is not None:
                report["batch_inspection"] = batch_inspection
            if pe_overlay_info is not None:
                report["pe_overlay"] = pe_overlay_info
            if model_inspection is not None:
                report["model_inspection"] = model_inspection
            stages.append({
                "name": "decepticon",
                "status": "ok",
                "duration_seconds": round(time.perf_counter() - stage_started, 3),
                "summary": f"Risk {report.get('symbols', {}).get('risk_score', 0)}",
            })

        # 2) REA
        if is_unsupported_extension(target_suffix, NON_PE_EXTENSIONS):
            rea_data = {
                "available": False,
                "status": "not_applicable",
                "reason": "Not applicable to this file format.",
            }
            stages.append({
                "name": "rea",
                "status": "not_applicable",
                "duration_seconds": 0.0,
                "summary": rea_data["reason"],
            })
        elif "rea" not in enabled_set:
            stages.append({
                "name": "rea",
                "status": "skipped",
                "duration_seconds": 0.0,
                "summary": "Skipped (disabled in Control Panel)",
            })
        elif cancel_event is not None and cancel_event.is_set():
            rea_data = {"available": False, "status": "cancelled", "reason": "Cancelled by user."}
            stages.append({
                "name": "rea",
                "status": "cancelled",
                "duration_seconds": 0.0,
                "summary": "Cancelled by user.",
            })
        else:
            active_step += 1
            if progress_callback:
                progress_callback("rea", active_step, total_active)
            stage_started = time.perf_counter()
            if cancel_event is None:
                rea_data = run_rea_inspection(pe_target)
            else:
                rea_data = run_rea_inspection(pe_target, cancel_event=cancel_event)
            if rea_data.get("available") and not rea_data.get("cancelled"):
                checks = rea_data.setdefault("checks", {})
                if pe_core_path is not None and work_target.suffix.lower() in {
                    ".exe", ".dll", ".pyd", ".sys", ".ocx", ".scr", ".cpl"
                }:
                    orig_cert = _run_rea_cmd(
                        "inspect-pe-certificates", work_target, cancel_event=cancel_event
                    )
                    if orig_cert is not None:
                        checks["inspect-pe-certificates"] = orig_cert
                cert_check = checks.get("inspect-pe-certificates")
                has_cert = isinstance(cert_check, dict) and bool(
                    cert_check.get("certificates") or cert_check.get("has_certificate_table")
                )
                if not has_cert and work_target.suffix.lower() in {
                    ".exe", ".dll", ".pyd", ".sys", ".ocx", ".scr", ".cpl"
                }:
                    auth_info = _inspect_windows_authenticode(work_target)
                    if auth_info is not None:
                        checks["inspect-pe-certificates"] = {
                            "has_certificate_table": True,
                            "authenticode_verified": True,
                            "certificates": [auth_info],
                        }
            if rea_data.get("cancelled"):
                rea_status = "cancelled"
            elif rea_data.get("available"):
                rea_status = "ok"
            else:
                rea_status = "not_configured"
            stages.append({
                "name": "rea",
                "status": rea_status,
                "duration_seconds": round(time.perf_counter() - stage_started, 3),
                "summary": rea_data.get("reason", f"{len(rea_data.get('checks', {}))} check(s)"),
            })

        # 3) CAPA, 4) FLOSS, 5) YARA
        ext_enabled = [name for name in TOOL_NAMES if name in enabled_set]
        not_applicable_tools = (
            NON_PE_UNSUPPORTED_TOOLS
            if is_unsupported_extension(target_suffix, NON_PE_EXTENSIONS)
            else set()
        )
        runnable_ext_enabled = [
            name for name in ext_enabled if name not in not_applicable_tools
        ]
        if runnable_ext_enabled:
            def _report_ext(name: str, _idx: int, _total: int) -> None:
                nonlocal active_step
                active_step += 1
                if progress_callback:
                    progress_callback(name, active_step, total_active)

            pe_ext = [
                name
                for name in ("capa", "floss")
                if name in runnable_ext_enabled
            ]
            orig_ext = [
                name for name in ("yara",) if name in runnable_ext_enabled
            ]
            ext_tools: dict[str, Any] = {}
            ext_kwargs: dict[str, Any] = {}
            if capa_timeout_seconds is not None:
                ext_kwargs["capa_timeout_seconds"] = capa_timeout_seconds
            if tool_timeout_seconds is not None:
                ext_kwargs["tool_timeout_seconds"] = tool_timeout_seconds
            if pe_ext:
                ext_tools.update(
                    run_extension_tools(
                        pe_target,
                        pe_ext,
                        executable_paths,
                        yara_rules_path,
                        progress_callback=_report_ext,
                        cancel_event=cancel_event,
                        **ext_kwargs,
                    )["tools"]
                )
            if orig_ext:
                ext_tools.update(
                    run_extension_tools(
                        work_target,
                        orig_ext,
                        executable_paths,
                        yara_rules_path,
                        progress_callback=_report_ext,
                        cancel_event=cancel_event,
                        **ext_kwargs,
                    )["tools"]
                )
        else:
            ext_tools = {}

        for name in TOOL_NAMES:
            if name in not_applicable_tools:
                tool_result = {
                    "status": "not_applicable",
                    "executable": "",
                    "version": "",
                    "summary": "Not applicable to script/model file formats.",
                    "duration_seconds": 0.0,
                }
            elif name not in enabled_set:
                tool_result = {
                    "status": "skipped",
                    "executable": "",
                    "version": "",
                    "summary": "Skipped (disabled in Control Panel)",
                    "duration_seconds": 0.0,
                }
            else:
                tool_result = ext_tools[name]
            tools[name] = tool_result
            stages.append({
                "name": name,
                "status": tool_result["status"],
                "duration_seconds": tool_result.get("duration_seconds", 0.0),
                "summary": tool_result.get("summary", ""),
            })
    finally:
        if pe_core_ctx is not None:
            pe_core_ctx.cleanup()
        if temp_ctx is not None:
            temp_ctx.cleanup()

    report["tools"] = tools
    report["pipeline"] = {
        "analyzed_at": analyzed_at,
        "order": [stage["name"] for stage in stages],
        "enabled": enabled_set,
        "analysis_mode": analysis_mode,
        "cancelled": bool(cancel_event is not None and cancel_event.is_set()),
        "stages": stages,
        "duration_seconds": round(time.perf_counter() - started, 3),
    }
    report["pipeline"]["analysis_status"] = summarize_analysis_status(stages)
    return {"report": report, "rea": rea_data}


def run_five_tool_analysis(
    target: Path,
    executable_paths: dict[str, str],
    yara_rules_path: str,
    progress_callback: Callable[[str, int, int], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Run Decepticon, REA, CAPA, FLOSS, and YARA in a fixed sequential order."""
    return run_selected_pipeline(
        target,
        list(ALL_PIPELINE_TOOLS),
        executable_paths,
        yara_rules_path,
        progress_callback=progress_callback,
        cancel_event=cancel_event,
    )


def summarize_floss_output(
    output: Any,
    limit: int | None = 35,
    max_str_len: int | None = 160,
) -> dict[str, Any]:
    """Extract compact or full FLOSS decoded/stack/tight/interesting static strings."""
    if not isinstance(output, dict):
        return {"decoded": [], "stack": [], "tight": [], "interesting_static": [], "counts": {}}
    strings_sec = output.get("strings") or {}
    if not isinstance(strings_sec, dict):
        return {"decoded": [], "stack": [], "tight": [], "interesting_static": [], "counts": {}}

    def _collect(key: str, cap: int | None) -> list[str]:
        items = strings_sec.get(key) or []
        out: list[str] = []
        seen: set[str] = set()
        for item in items:
            val = item.get("string") if isinstance(item, dict) else str(item)
            val = (val or "").strip()
            if val and val not in seen:
                seen.add(val)
                out.append(val[:max_str_len] if max_str_len is not None else val)
            if cap is not None and len(out) >= cap:
                break
        return out

    decoded = _collect("decoded_strings", limit)
    stack = _collect("stack_strings", limit)
    tight = _collect("tight_strings", limit)

    interesting_static: list[str] = []
    seen_static: set[str] = set()
    for item in strings_sec.get("static_strings") or []:
        val = item.get("string") if isinstance(item, dict) else str(item)
        val = (val or "").strip()
        if not val or val in seen_static:
            continue
        low = val.lower()
        if (
            "http://" in low
            or "https://" in low
            or "\\\\" in val
            or any(kw in low for kw in SECURITY_KEYWORDS)
        ):
            seen_static.add(val)
            interesting_static.append(
                val[:max_str_len] if max_str_len is not None else val
            )
        if limit is not None and len(interesting_static) >= limit:
            break

    counts = {
        "static": len(strings_sec.get("static_strings") or []),
        "decoded": len(strings_sec.get("decoded_strings") or []),
        "stack": len(strings_sec.get("stack_strings") or []),
        "tight": len(strings_sec.get("tight_strings") or []),
    }
    return {
        "decoded": decoded,
        "stack": stack,
        "tight": tight,
        "interesting_static": interesting_static,
        "counts": counts,
    }


def summarize_tool_for_llm(name: str, tool_result: dict[str, Any]) -> dict[str, Any]:
    """Create a compact summary of an extension tool result for LLM prompts and reports."""
    status = tool_result.get("status", "unknown")
    summary: dict[str, Any] = {
        "status": status,
        "duration_seconds": tool_result.get("duration_seconds", 0.0),
        "summary": tool_result.get("summary", ""),
    }
    if status != "ok":
        return summary
    output = tool_result.get("output")
    if name == "capa" and isinstance(output, dict):
        rules = list((output.get("rules") or {}).keys())
        summary["matched_rules_count"] = len(rules)
        summary["matched_rules"] = rules[:35]
    elif name == "floss":
        floss_sum = summarize_floss_output(output, limit=25)
        summary["counts"] = floss_sum["counts"]
        summary["decoded"] = floss_sum["decoded"][:15]
        summary["stack"] = floss_sum["stack"][:15]
        summary["tight"] = floss_sum["tight"][:15]
        summary["interesting_static"] = floss_sum["interesting_static"][:15]
    elif name == "yara" and isinstance(output, list):
        summary["match_count"] = len(output)
        summary["matches"] = output[:35]
    return summary


def build_llm_triage_payload(
    report: dict[str, Any],
    *,
    unlimited: bool = False,
) -> dict[str, Any]:
    """Build a bounded report payload so CAPA/FLOSS raw JSON never crowds out other tools."""
    if unlimited:
        return dict(report)
    compact = dict(report)
    tools = report.get("tools")
    if isinstance(tools, dict):
        compact["tools"] = {
            name: summarize_tool_for_llm(name, res)
            for name, res in tools.items()
            if isinstance(res, dict)
        }
    return compact


_ANALYSIS_STATUS_LABELS = {
    "complete": "완료",
    "partial": "부분 완료",
    "not_applicable": "해당 없음",
    "failed": "실패",
    "not_inspected": "미검사",
}


def summarize_analysis_status(stages: list[dict[str, Any]]) -> str:
    """Summarize stages without treating N/A as failure."""
    if not stages:
        return "not_inspected"
    applicable = [
        stage
        for stage in stages
        if stage.get("status") != "not_applicable"
    ]
    if not applicable:
        return "not_applicable"
    statuses = {str(stage.get("status", "unknown")) for stage in applicable}
    completed = "ok" in statuses
    failed = bool(statuses & {"error", "timeout"})
    uninspected = bool(
        statuses
        & {"skipped", "not_configured", "cancelled", "limited", "unknown"}
    )
    if failed:
        return "partial" if completed else "failed"
    if uninspected:
        return "partial" if completed else "not_inspected"
    return "complete"


def compute_overall_triage_summary(report: dict[str, Any]) -> dict[str, Any]:
    """Aggregate Decepticon risk and CAPA/FLOSS/YARA detections for overview UI."""
    decepticon_ran = "symbols" in report
    risk_score = report.get("symbols", {}).get("risk_score", 0) if decepticon_ran else None
    tools = report.get("tools") or {}

    yara_matches = 0
    yara_res = tools.get("yara") or {}
    if yara_res.get("status") == "ok" and isinstance(yara_res.get("output"), list):
        yara_matches = len(yara_res["output"])

    capa_rules = 0
    capa_res = tools.get("capa") or {}
    if capa_res.get("status") == "ok" and isinstance(capa_res.get("output"), dict):
        capa_rules = len(capa_res["output"].get("rules") or {})

    floss_obf = 0
    floss_res = tools.get("floss") or {}
    if floss_res.get("status") == "ok":
        counts = summarize_floss_output(floss_res.get("output"), limit=10).get("counts", {})
        floss_obf = counts.get("decoded", 0) + counts.get("stack", 0) + counts.get("tight", 0)

    severity = "low"
    pipeline = report.get("pipeline") or {}
    stages = pipeline.get("stages") or []
    analysis_status = pipeline.get("analysis_status")
    if not analysis_status:
        analysis_status = summarize_analysis_status(stages)
    if analysis_status not in _ANALYSIS_STATUS_LABELS:
        analysis_status = summarize_analysis_status(stages)
    if pipeline.get("cancelled") and analysis_status == "complete":
        analysis_status = "partial"
    incomplete = bool(pipeline) and analysis_status in {
        "partial",
        "failed",
        "not_inspected",
    }
    source_counts = (report.get("source_inspection") or {}).get("counts")
    if not isinstance(source_counts, dict):
        source_counts = {}
    source_risk_findings = sum(
        count
        for category, count in source_counts.items()
        if isinstance(count, int) and not isinstance(count, bool)
        if category
        in {
            "dynamic_code",
            "external_command",
            "network_or_download",
            "file_write_or_delete",
            "hardcoded_secret",
            "dangerous_deserialization",
        }
    )
    batch_finding_count = (
        (report.get("batch_inspection") or {}).get("finding_count", 0)
    )
    if not isinstance(batch_finding_count, int) or isinstance(
        batch_finding_count,
        bool,
    ):
        batch_finding_count = 0
    model_risk = str((report.get("model_inspection") or {}).get("risk_level") or "")
    if (
        yara_matches > 0
        or (risk_score is not None and risk_score >= 15)
        or capa_rules >= 15
        or model_risk == "high"
    ):
        severity = "high"
    elif (
        (risk_score is not None and risk_score >= 5)
        or capa_rules > 0
        or floss_obf > 0
        or model_risk == "medium"
        or source_risk_findings > 0
        or batch_finding_count > 0
    ):
        severity = "medium"
    elif incomplete and not report.get("model_inspection"):
        severity = "unknown"

    return {
        "decepticon_ran": decepticon_ran,
        "risk_score": risk_score,
        "yara_matches": yara_matches,
        "capa_rules": capa_rules,
        "floss_obfuscated": floss_obf,
        "source_risk_findings": source_risk_findings,
        "batch_findings": batch_finding_count,
        "severity": severity,
        "incomplete": incomplete,
        "analysis_status": analysis_status,
        "analysis_status_label": _ANALYSIS_STATUS_LABELS.get(
            analysis_status,
            _ANALYSIS_STATUS_LABELS["not_inspected"],
        ),
    }


_SYMBOL_SCORE_WEIGHTS = (
    ("command_exec", "명령/프로세스 실행 API", 4),
    ("dynamic_code", "동적 코드 로딩·메모리 API", 3),
    ("dangerous_c", "메모리 취약 가능 C 함수", 3),
    ("network", "네트워크 통신 API", 2),
    ("anti_debug", "안티디버깅 API", 2),
    ("crypto", "암호화 API", 1),
    ("sanitizers", "보안 새니타이저(-)", -2),
)
_SYMBOL_SCORE_WEIGHTS_EN = {
    "command_exec": "Command/Process Execution API",
    "dynamic_code": "Dynamic Code/Memory API",
    "dangerous_c": "Memory-Unsafe C Function",
    "network": "Network Communication API",
    "anti_debug": "Anti-Debugging API",
    "crypto": "Cryptography API",
    "sanitizers": "Security Sanitizer (-)",
}
_PACKER_STUB_APIS = {
    "LoadLibraryA",
    "LoadLibraryW",
    "GetProcAddress",
    "VirtualProtect",
    "VirtualAlloc",
}


def explain_triage_risk(
    report: dict[str, Any],
    rea_data: dict[str, Any] | None = None,
    lang: str = "ko",
) -> dict[str, Any]:
    """Explain why the triage risk score occurred and how packer/signature/CAPA context affects it."""
    is_ko = lang == "ko"
    symbols = report.get("symbols") or {}
    decepticon_ran = "symbols" in report
    risk_score = symbols.get("risk_score", 0) if decepticon_ran else None

    breakdown: list[dict[str, Any]] = []
    if decepticon_ran:
        for key, label_ko, weight in _SYMBOL_SCORE_WEIGHTS:
            items = [str(x) for x in (symbols.get(key) or [])]
            if not items:
                continue
            delta = len(items) * weight
            label = label_ko if is_ko else _SYMBOL_SCORE_WEIGHTS_EN.get(key, key)
            breakdown.append(
                {
                    "category": key,
                    "label": label,
                    "weight": weight,
                    "count": len(items),
                    "delta": delta,
                    "items": items,
                }
            )

    packer = report.get("packer") or {}
    likely_packed = bool(packer.get("likely_packed"))
    packer_name = str(packer.get("packer") or "").strip()
    entropy = packer.get("entropy")

    dyn_items = {str(x) for x in (symbols.get("dynamic_code") or [])}
    other_risky = any(
        bool(symbols.get(k))
        for k in ("command_exec", "dangerous_c", "network", "anti_debug")
    )
    packer_stub_likely = (
        likely_packed
        and bool(dyn_items)
        and dyn_items.issubset(_PACKER_STUB_APIS)
        and not other_risky
    )

    tools = report.get("tools") or {}
    capa_res = tools.get("capa") or {}
    capa_rules_dict: dict[str, Any] = {}
    if capa_res.get("status") == "ok" and isinstance(capa_res.get("output"), dict):
        capa_rules_dict = capa_res["output"].get("rules") or {}

    capa_packer_limited = any(
        "packer file limitation" in r.lower() or r.lower().startswith("packed with ")
        for r in capa_rules_dict
    ) or "appears to be packed" in str(capa_res.get("stderr") or "").lower()

    capa_attck: list[str] = []
    seen_attck: set[str] = set()
    for r_data in capa_rules_dict.values():
        meta = (r_data or {}).get("meta") if isinstance(r_data, dict) else None
        if not isinstance(meta, dict):
            continue
        for entry in meta.get("att&ck") or []:
            if isinstance(entry, dict):
                tactic = str(entry.get("tactic") or "")
                technique = str(entry.get("technique") or "")
                eid = str(entry.get("id") or "")
                text = " / ".join(p for p in (tactic, technique) if p)
                if eid:
                    text = f"{text} ({eid})" if text else eid
            else:
                text = str(entry)
            if text and text not in seen_attck:
                seen_attck.add(text)
                capa_attck.append(text)

    # Extract signature & hardening status from either report["rea"] summary or raw rea_data
    signed: bool | None = None
    authenticode_verified = False
    rea_summary = report.get("rea") or {}
    if rea_summary.get("available"):
        cert_s = rea_summary.get("certificates") or {}
        if "signed" in cert_s:
            signed = bool(cert_s.get("signed"))
            authenticode_verified = bool(cert_s.get("authenticode_verified"))
    elif isinstance(rea_data, dict) and rea_data.get("available"):
        cert_raw = (rea_data.get("checks") or {}).get("inspect-pe-certificates")
        if isinstance(cert_raw, dict):
            signed = bool(cert_raw.get("certificates") or cert_raw.get("has_certificate_table"))
            authenticode_verified = bool(cert_raw.get("authenticode_verified"))

    context_notes: list[str] = []
    if is_ko:
        if breakdown:
            parts = [
                f"{b['label']} {b['count']}건({b['delta']:+d}점: {', '.join(b['items'][:5])})"
                for b in breakdown
            ]
            context_notes.append(f"위험 점수({risk_score}점) 산정 내역: " + " + ".join(parts))
        elif decepticon_ran:
            context_notes.append("위험 점수(0점): 탐지된 고위험 API 심볼이 없습니다.")

        if packer_stub_likely:
            p_label = packer_name or f"엔트로피 {entropy}"
            context_notes.append(
                f"패킹 맥락 해석: {p_label} 패킹 환경에서 언패커 스텁이 실행 시 사용하는 기본 API"
                f"({', '.join(sorted(dyn_items))})만 탐지되었으며, 명령 실행·네트워크·안티디버깅 API는 없습니다."
            )
        if capa_packer_limited:
            context_notes.append(
                "CAPA 분석 제한: 패킹으로 인해 CAPA가 실제 내부 로직이 아닌 언패커 스텁 위주로만 분석했습니다(언패킹 후 재검사 시 상세 행위 확인 가능)."
            )
        if signed is True:
            context_notes.append(
                "디지털 서명: 유효한 코드 서명 테이블/Authenticode 서명이 확인되었습니다(정상 유틸리티 가능성 참고)."
                if authenticode_verified
                else "디지털 서명: PE 인증서 테이블이 존재합니다(서명자/유효성은 Windows 속성에서 추가 확인 가능)."
            )
        elif signed is False:
            context_notes.append("디지털 서명: 코드 서명이 확인되지 않았습니다.")

        overlay = report.get("pe_overlay")
        if isinstance(overlay, dict):
            orig_mib = overlay.get("original_size_bytes", 0) / (1024 * 1024)
            core_mib = overlay.get("pe_core_size_bytes", 0) / (1024 * 1024)
            ov_mib = overlay.get("overlay_size_bytes", 0) / (1024 * 1024)
            stages = (report.get("pipeline") or {}).get("stages") or []
            stage_status = {
                str(st.get("name")): str(st.get("status"))
                for st in stages
                if isinstance(st, dict)
            }
            core_labels = {
                "decepticon": "Decepticon",
                "rea": "REA",
                "capa": "CAPA",
                "floss": "FLOSS",
            }
            if stage_status:
                ran_core = [
                    label
                    for key, label in core_labels.items()
                    if stage_status.get(key) == "ok"
                ]
                yara_ran = stage_status.get("yara") == "ok"
            else:
                ran_core = ["Decepticon"]
                yara_ran = False
            core_text = "·".join(ran_core) if ran_core else "PE 코어 검사"
            full_text = "YARA·해시·서명" if yara_ran else "해시·서명"
            context_notes.append(
                f"대용량 PE 분리 분석: 전체 {orig_mib:.1f} MiB 중 PE 실행 코드({core_mib:.2f} MiB)로 {core_text}를 수행하고, "
                f"Overlay({ov_mib:.1f} MiB) 포함 전체 파일로 {full_text}을 검증했습니다."
            )
    else:
        if breakdown:
            parts = [
                f"{b['label']} x{b['count']} ({b['delta']:+d} pts: {', '.join(b['items'][:5])})"
                for b in breakdown
            ]
            context_notes.append(f"Risk score ({risk_score} pts) breakdown: " + " + ".join(parts))
        elif decepticon_ran:
            context_notes.append("Risk score (0 pts): No high-risk API symbols detected.")

        if packer_stub_likely:
            p_label = packer_name or f"Entropy {entropy}"
            context_notes.append(
                f"Packer context: Only standard unpacker-stub APIs ({', '.join(sorted(dyn_items))}) "
                f"were detected under {p_label}; no command execution, network, or anti-debug APIs were found."
            )
        if capa_packer_limited:
            context_notes.append(
                "CAPA limitation: Because the binary appears packed, CAPA mostly analyzed the unpacker stub rather than inner logic."
            )
        if signed is True:
            context_notes.append(
                "Digital signature: Valid code signature / Authenticode verified."
                if authenticode_verified
                else "Digital signature: PE certificate table present (verify signer/trust in Windows properties)."
            )
        elif signed is False:
            context_notes.append("Digital signature: No valid code signature detected.")

        overlay = report.get("pe_overlay")
        if isinstance(overlay, dict):
            orig_mib = overlay.get("original_size_bytes", 0) / (1024 * 1024)
            core_mib = overlay.get("pe_core_size_bytes", 0) / (1024 * 1024)
            ov_mib = overlay.get("overlay_size_bytes", 0) / (1024 * 1024)
            stages = (report.get("pipeline") or {}).get("stages") or []
            stage_status = {
                str(st.get("name")): str(st.get("status"))
                for st in stages
                if isinstance(st, dict)
            }
            core_labels = {
                "decepticon": "Decepticon",
                "rea": "REA",
                "capa": "CAPA",
                "floss": "FLOSS",
            }
            if stage_status:
                ran_core = [
                    label
                    for key, label in core_labels.items()
                    if stage_status.get(key) == "ok"
                ]
                yara_ran = stage_status.get("yara") == "ok"
            else:
                ran_core = ["Decepticon"]
                yara_ran = False
            core_text = "/".join(ran_core) if ran_core else "PE core checks"
            full_text = "YARA/hash/signature" if yara_ran else "hash/signature"
            context_notes.append(
                f"Large PE split analysis: Ran {core_text} on PE core ({core_mib:.2f} MiB of {orig_mib:.1f} MiB), "
                f"and {full_text} checks on the full file including overlay ({ov_mib:.1f} MiB)."
            )

    return {
        "risk_score": risk_score,
        "breakdown": breakdown,
        "packer_stub_likely": packer_stub_likely,
        "capa_packer_limited": capa_packer_limited,
        "capa_attck": capa_attck[:8],
        "signed": signed,
        "context_notes": context_notes,
    }


def build_developer_release_checklist(
    report: dict[str, Any],
    rea_data: dict[str, Any] | None = None,
    lang: str = "ko",
) -> dict[str, Any]:
    """Translate 5-tool static findings into an app-developer pre-release security & AV-FP checklist."""
    is_ko = lang == "ko"
    binary = report.get("binary") or {}
    packer = report.get("packer") or {}
    symbols = report.get("symbols") or {}
    interesting = report.get("interesting_strings") or {}
    risk_exp = explain_triage_risk(report, rea_data, lang=lang)
    target_extension = Path(str(report.get("file") or "")).suffix.lower()
    non_pe_file = target_extension in NON_PE_EXTENSIONS
    batch_file = target_extension in BATCH_EXTENSIONS

    # Extract hardening rows from REA (raw rea_data or summarized report["rea"])
    hardening_rows: dict[str, str] = {}
    rea_hardening = None
    if isinstance(rea_data, dict) and rea_data.get("available"):
        rea_hardening = (rea_data.get("checks") or {}).get("inspect-binary-hardening")
    elif (report.get("rea") or {}).get("available"):
        rea_hardening = (report.get("rea") or {}).get("hardening")
    if isinstance(rea_hardening, dict):
        for img in rea_hardening.get("images") or []:
            for row in img.get("rows") or []:
                prop = str(row.get("property") or "")
                state = str(row.get("state") or "")
                if prop and state:
                    hardening_rows[prop] = state

    aslr = (
        "not_applicable"
        if non_pe_file
        else hardening_rows.get("dynamic_base")
        or (
            "enabled"
            if binary.get("pie") is True
            else ("disabled" if binary.get("pie") is False else "unknown")
        )
    )
    dep = (
        "not_applicable"
        if non_pe_file
        else hardening_rows.get("nx_compat")
        or (
            "enabled"
            if binary.get("nx") is True
            else ("disabled" if binary.get("nx") is False else "unknown")
        )
    )
    cfg = (
        "not_applicable"
        if non_pe_file
        else hardening_rows.get("guard_cf")
        or hardening_rows.get("cfg_instrumented")
        or "unknown"
    )
    debug_rec = hardening_rows.get("debug_record_present", "unknown")
    signed = risk_exp["signed"]
    signature_state = (
        "not_applicable"
        if batch_file
        else "enabled"
        if signed is True
        else "disabled"
        if signed is False
        else "unknown"
    )

    hardening_items = [
        ("ASLR (주소 공간 무작위화)" if is_ko else "ASLR (Address Space Layout Randomization)", aslr),
        ("DEP / NX (데이터 실행 방지)" if is_ko else "DEP / NX (Data Execution Prevention)", dep),
        ("CFG (제어 흐름 보호)" if is_ko else "CFG (Control Flow Guard)", cfg),
        ("디지털 서명 (Authenticode)" if is_ko else "Digital Signature (Authenticode)", signature_state),
    ]

    av_fp_risks: list[str] = []
    recommendations: list[str] = []

    if not is_ko:
        if packer.get("likely_packed"):
            p_name = packer.get("packer") or f"Entropy {packer.get('entropy', '-')}"
            av_fp_risks.append(f"[AV False-Positive Risk] Packing detected ({p_name}) — packers like UPX often trigger heuristic alerts.")
            recommendations.append("Avoid runtime packers such as UPX for release builds.")
        if signed is False:
            av_fp_risks.append("[Trust Warning] Unsigned binary — may trigger SmartScreen or AV reputation warnings.")
            recommendations.append("Sign the binary with Authenticode or publish its SHA-256 checksum alongside it.")
        if aslr == "disabled":
            recommendations.append("Enable ASLR (/DYNAMICBASE) in compiler/linker flags.")
        if dep == "disabled":
            recommendations.append("Enable DEP (/NXCOMPAT) in compiler/linker flags.")
        if cfg == "disabled":
            recommendations.append("Consider enabling Control Flow Guard (/guard:cf) for sensitive native binaries.")
        if debug_rec == "enabled":
            av_fp_risks.append("[Info Exposure] Debug record (PDB path) present — local build paths may be exposed.")
            recommendations.append("Use /PDBALTPATH in release builds to strip local user paths.")
        dyn_apis = set(symbols.get("dynamic_code") or [])
        if dyn_apis & {"VirtualProtect", "VirtualAlloc", "CreateRemoteThread", "NtCreateThreadEx"}:
            av_fp_risks.append(
                f"[Behavioral Watch] Contains memory-protection/remote-thread APIs ({', '.join(sorted(dyn_apis))})."
            )
        if interesting.get("secret") or interesting.get("private_key"):
            av_fp_risks.append("[Sensitive Data] Plaintext key/token pattern detected in binary or script.")
            recommendations.append("Remove hardcoded keys/tokens and move them to external config or environment variables.")

        lines = ["=== [Developer Pre-Release Security & False-Positive Check] ==="]
        status_map = {
            "enabled": "Good (Enabled)",
            "disabled": "Disabled (Recommended)",
            "unknown": "Unknown",
            "not_applicable": "N/A",
        }
        lines.append("• Binary Hardening:")
        for label, state in hardening_items:
            lines.append(f"  - {label}: {status_map.get(state, state)}")
        if av_fp_risks:
            lines.append("• AV False-Positive & Exposure Check:")
            lines.extend(f"  - {item}" for item in av_fp_risks)
        else:
            lines.append("• AV False-Positive & Exposure Check: No notable triggers (packing, plaintext keys, etc.)")
        if batch_file:
            lines.append("• Batch Script Signature Policy: Not Checked")
        if recommendations:
            lines.append("• Recommendations:")
            lines.extend(f"  - {rec}" for rec in recommendations)
        return {
            "hardening": dict(hardening_items),
            "av_fp_risks": av_fp_risks,
            "recommendations": recommendations,
            "script_signature_policy": "not_checked" if batch_file else None,
            "formatted_text": "\n".join(lines),
        }

    if packer.get("likely_packed"):
        p_name = packer.get("packer") or f"엔트로피 {packer.get('entropy', '-')}"
        av_fp_risks.append(f"[백신 오탐 주의] 패킹 감지({p_name}) — UPX 등 패킹은 백신 휴리스틱 오탐의 주요 원인입니다.")
        recommendations.append("배포용 빌드는 UPX 등 실행 압축을 피하고 비패킹 상태로 배포하는 것을 권장합니다.")
    if signed is False:
        av_fp_risks.append("[배포 신뢰도 주의] 코드 서명 없음 — SmartScreen·백신 평판 차단에 걸릴 수 있습니다.")
        recommendations.append("가능하면 Authenticode 코드 서명을 적용하거나 SHA-256 해시를 함께 배포하세요.")
    if aslr == "disabled":
        recommendations.append("컴파일/링커 옵션에 ASLR(/DYNAMICBASE)을 활성화하세요.")
    if dep == "disabled":
        recommendations.append("컴파일/링커 옵션에 DEP(/NXCOMPAT)를 활성화하세요.")
    if cfg == "disabled":
        recommendations.append("민감한 네이티브 바이너리라면 Control Flow Guard(/guard:cf) 적용을 검토하세요.")
    if debug_rec == "enabled":
        av_fp_risks.append("[정보 노출 주의] 디버그 레코드(PDB 경로 등) 포함 — 로컬 빌드 경로 노출 가능.")
        recommendations.append("릴리스 빌드 시 /PDBALTPATH 등으로 로컬 사용자 경로가 남지 않게 정리하세요.")

    dyn_apis = set(symbols.get("dynamic_code") or [])
    if dyn_apis & {"VirtualProtect", "VirtualAlloc", "CreateRemoteThread", "NtCreateThreadEx"}:
        av_fp_risks.append(
            f"[백신 행위감시 주의] 메모리 보호/원격 스레드 API({', '.join(sorted(dyn_apis))}) 포함."
        )
    if interesting.get("secret") or interesting.get("private_key"):
        av_fp_risks.append("[민감 정보 주의] 바이너리/스크립트 내 키·토큰 패턴이 평문으로 포함되었습니다.")
        recommendations.append("하드코딩된 키/토큰을 제거하고 외부 설정·환경변수로 분리하세요.")

    lines = ["=== [개발자 배포 전 보안·오탐 자가 점검] ==="]
    status_map = {
        "enabled": "양호(적용됨)",
        "disabled": "미적용(개선 권장)",
        "unknown": "미확인",
        "not_applicable": "해당 없음",
    }
    lines.append("• 바이너리 보안 설정:")
    for label, state in hardening_items:
        lines.append(f"  - {label}: {status_map.get(state, state)}")
    if av_fp_risks:
        lines.append("• 백신 오탐·노출 점검:")
        lines.extend(f"  - {item}" for item in av_fp_risks)
    else:
        lines.append("• 백신 오탐·노출 점검: 특이 오탐 유발 요소(패킹·평문 키 등) 없음")
    if batch_file:
        lines.append("• 배치 스크립트 서명 정책: 미검사")
    if recommendations:
        lines.append("• 개발 개선 권장:")
        lines.extend(f"  - {rec}" for rec in recommendations)

    return {
        "hardening": dict(hardening_items),
        "av_fp_risks": av_fp_risks,
        "recommendations": recommendations,
        "script_signature_policy": "not_checked" if batch_file else None,
        "formatted_text": "\n".join(lines),
    }


def format_extension_tool_display(
    name: str,
    tool_result: dict[str, Any],
    *,
    lang: str = "ko",
    raw_json_max_bytes: int | None = None,
) -> str:
    """Format an extension tool tab with a human-readable summary above raw JSON."""
    is_ko = lang == "ko"
    raw_status = str(tool_result.get("status", "unknown"))
    badge = format_stage_status_badge(raw_status, lang=lang)
    if is_ko:
        lines = [
            f"=== {name.upper()} 요약 ===",
            f"상태: {badge} ({raw_status}) | 소요: {tool_result.get('duration_seconds', 0.0)}초",
        ]
        if tool_result.get("version"):
            lines.append(f"버전: {tool_result['version']}")
        if tool_result.get("executable"):
            lines.append(f"실행 파일: {tool_result['executable']}")
        if tool_result.get("summary"):
            lines.append(f"요약: {tool_result['summary']}")
    else:
        lines = [
            f"=== {name.upper()} Summary ===",
            f"Status: {badge} ({raw_status}) | Duration: {tool_result.get('duration_seconds', 0.0)}s",
        ]
        if tool_result.get("version"):
            lines.append(f"Version: {tool_result['version']}")
        if tool_result.get("executable"):
            lines.append(f"Executable: {tool_result['executable']}")
        if tool_result.get("summary"):
            lines.append(f"Summary: {tool_result['summary']}")

    if tool_result.get("status") == "ok":
        output = tool_result.get("output")
        if name == "capa" and isinstance(output, dict):
            rules_dict = output.get("rules") or {}
            rules = list(rules_dict.keys())
            if "appears to be packed" in str(tool_result.get("stderr") or "").lower() or any(
                "packer file limitation" in r.lower() for r in rules
            ):
                lines.append(
                    "\n[주의] 패킹된 바이너리로 감지되어 언패커 스텁 위주의 제한된 행위만 탐지되었을 수 있습니다."
                    if is_ko
                    else "\n[Warning] Binary appears packed; CAPA may only show limited unpacker-stub behavior."
                )
            lines.append(
                f"\n[탐지된 기능 ({len(rules)}건)]"
                if is_ko
                else f"\n[Detected Capabilities ({len(rules)})]"
            )
            for r in rules:
                meta = (rules_dict.get(r) or {}).get("meta") if isinstance(rules_dict.get(r), dict) else None
                tags: list[str] = []
                if isinstance(meta, dict):
                    ns = str(meta.get("namespace") or "").strip()
                    if ns:
                        tags.append(ns)
                    attck = meta.get("att&ck") or []
                    if attck:
                        first = attck[0]
                        if isinstance(first, dict):
                            eid = str(first.get("id") or "")
                            tech = str(first.get("technique") or "")
                            tags.append(f"{tech} {eid}".strip())
                        else:
                            tags.append(str(first))
                suffix = f"  [{', '.join(tags)}]" if tags else ""
                lines.append(f"  - {r}{suffix}")
        elif name == "floss":
            fs = summarize_floss_output(output, limit=None, max_str_len=None)
            cnt = fs["counts"]
            stat_hdr = "[문자열 통계]" if is_ko else "[String Stats]"
            lines.append(
                f"\n{stat_hdr} static={cnt.get('static', 0)} / "
                f"decoded={cnt.get('decoded', 0)} / stack={cnt.get('stack', 0)} / tight={cnt.get('tight', 0)}"
            )
            label_pairs = (
                ("디코딩 문자열 (decoded)", "decoded"),
                ("스택 문자열 (stack)", "stack"),
                ("타이트 문자열 (tight)", "tight"),
                ("주요 정적 문자열 (URL/키워드)", "interesting_static"),
            ) if is_ko else (
                ("Decoded Strings (decoded)", "decoded"),
                ("Stack Strings (stack)", "stack"),
                ("Tight Strings (tight)", "tight"),
                ("Notable Static Strings (URL/Keyword)", "interesting_static"),
            )
            for label, key in label_pairs:
                vals = fs[key]
                if vals:
                    lines.append(f"\n[{label}]")
                    for v in vals:
                        lines.append(f"  {v}")
        elif name == "yara" and isinstance(output, list):
            lines.append(
                f"\n[매칭 룰 ({len(output)}건)]"
                if is_ko
                else f"\n[Matched Rules ({len(output)})]"
            )
            for m in output:
                lines.append(f"  - {m}")

    lines.append("\n=== 원본 JSON ===" if is_ko else "\n=== Raw JSON ===")
    raw_json = json.dumps(tool_result, ensure_ascii=False, indent=2)
    if raw_json_max_bytes is not None and len(raw_json.encode("utf-8")) > raw_json_max_bytes:
        compact_result = summarize_tool_for_llm(name, tool_result)
        raw_kb = len(raw_json.encode("utf-8")) / 1024
        notice = (
            f"[웹 열람 최적화를 위해 대용량 원본 JSON({raw_kb:.1f} KiB)을 요약본으로 대체했습니다. 전체 원본은 '저장 → JSON'을 이용하세요.]"
            if is_ko
            else f"[Large raw JSON ({raw_kb:.1f} KiB) replaced with compact summary for fast web viewing. Use 'Save -> JSON' for full raw output.]"
        )
        lines.append(notice)
        lines.append(json.dumps(compact_result, ensure_ascii=False, indent=2))
    else:
        lines.append(raw_json)
    return "\n".join(lines)


def inspect_tool_readiness(
    executable_paths: dict[str, str],
    yara_rules_path: str,
) -> dict[str, dict[str, str]]:
    """Return quick readiness status for all five analysis tools without running them."""
    status: dict[str, dict[str, str]] = {}
    status["decepticon"] = (
        {"status": "ready", "detail": str(REVERSING_DIR)}
        if (REVERSING_DIR / "binary.py").is_file()
        else {"status": "not_configured", "detail": "Reversing module missing"}
    )
    node_exe = shutil.which("node")
    if REA_ENTRY.is_file() and node_exe:
        status["rea"] = {"status": "ready", "detail": str(REA_ENTRY)}
    elif not REA_ENTRY.is_file():
        status["rea"] = {"status": "not_configured", "detail": "rea.mjs missing"}
    else:
        status["rea"] = {"status": "not_configured", "detail": "Node.js missing"}

    for name in ("capa", "floss"):
        exe = _resolve_tool_executable(name, executable_paths.get(name, ""))
        status[name] = (
            {"status": "ready", "detail": str(exe)}
            if exe is not None
            else {"status": "not_configured", "detail": f"{name}.exe missing"}
        )

    yara_exe = _resolve_tool_executable("yara", executable_paths.get("yara", ""))
    raw_rules = yara_rules_path.strip() or default_yara_rules_path()
    rules_dir = Path(raw_rules).expanduser() if raw_rules else None
    if yara_exe is None:
        status["yara"] = {"status": "not_configured", "detail": "yara.exe missing"}
    elif rules_dir is None or not rules_dir.is_dir():
        status["yara"] = {"status": "not_configured", "detail": "YARA rules folder missing"}
    else:
        rule_files = [p for p in rules_dir.rglob("*") if p.is_file() and p.suffix.lower() in {".yar", ".yara"}]
        if not rule_files:
            status["yara"] = {"status": "not_configured", "detail": "No .yar/.yara rules"}
        else:
            status["yara"] = {
                "status": "ready",
                "detail": str(yara_exe),
                "rule_count": str(len(rule_files)),
            }
    return status


def extract_unified_iocs(report: dict[str, Any]) -> dict[str, Any]:
    """Collect hashes, network indicators, YARA hits, CAPA rules, and FLOSS decoded strings."""
    interesting = report.get("interesting_strings") or {}
    rea = report.get("rea") or {}
    tools = report.get("tools") or {}

    floss_obf: list[str] = []
    floss_res = tools.get("floss") or {}
    if floss_res.get("status") == "ok":
        fs = summarize_floss_output(
            floss_res.get("output"), limit=None, max_str_len=None
        )
        for key in ("decoded", "stack", "tight", "interesting_static"):
            for val in fs[key]:
                if val not in floss_obf:
                    floss_obf.append(val)

    yara_hits: list[str] = []
    yara_res = tools.get("yara") or {}
    if yara_res.get("status") == "ok" and isinstance(yara_res.get("output"), list):
        yara_hits = list(yara_res["output"])

    capa_rules: list[str] = []
    capa_res = tools.get("capa") or {}
    if capa_res.get("status") == "ok" and isinstance(capa_res.get("output"), dict):
        capa_rules = list((capa_res["output"].get("rules") or {}).keys())

    return {
        "file": report.get("file", ""),
        "sha256": report.get("sha256", ""),
        "imphash": rea.get("imphash", ""),
        "urls": list(interesting.get("url") or []),
        "ips": list(interesting.get("ip") or []),
        "emails": list(interesting.get("email") or []),
        "yara_matches": yara_hits,
        "capa_rules": capa_rules,
        "floss_strings": floss_obf,
    }


def format_unified_iocs_text(report: dict[str, Any]) -> str:
    iocs = extract_unified_iocs(report)
    lines = [
        f"File: {iocs['file']}",
        f"SHA-256: {iocs['sha256']}",
    ]
    if iocs["imphash"]:
        lines.append(f"Imphash: {iocs['imphash']}")
    for label, key in (
        ("URLs", "urls"),
        ("IPs", "ips"),
        ("Emails", "emails"),
        ("YARA Matches", "yara_matches"),
        ("CAPA Capabilities", "capa_rules"),
        ("FLOSS Obfuscated/IOC Strings", "floss_strings"),
    ):
        vals = iocs[key]
        if vals:
            lines.append(f"\n[{label} ({len(vals)})]")
            lines.extend(f"  {v}" for v in vals)
    return "\n".join(lines)


def _is_batch_script_target(target: Any) -> bool:
    return (
        isinstance(target, str)
        and Path(target.replace("\\", "/")).suffix.lower()
        in BATCH_EXTENSIONS
    )


def _batch_display_counts(
    batch_result: dict[str, Any],
) -> dict[str, Any]:
    raw_counts = batch_result.get("counts") or {}
    if not isinstance(raw_counts, dict):
        return {}
    counts = dict(raw_counts)
    findings = batch_result.get("findings") or []
    batch_calls = sum(
        1
        for finding in findings
        if isinstance(finding, dict)
        and finding.get("category") == "external_command"
        and _is_batch_script_target(finding.get("execution_target"))
    )
    if batch_calls:
        external_count = counts.get("external_command", 0)
        if not isinstance(external_count, int) or isinstance(
            external_count,
            bool,
        ):
            external_count = 0
        if external_count > batch_calls:
            counts["external_command"] = external_count - batch_calls
        else:
            counts.pop("external_command", None)
        counts["batch_script_call"] = batch_calls
    return counts


def _format_python_dependencies(deps: object, lang: str = "ko") -> str:
    if not isinstance(deps, dict):
        return ""
    stdlib = [str(x) for x in deps.get("stdlib") or [] if x]
    local = [str(x) for x in deps.get("local") or [] if x]
    external = [str(x) for x in deps.get("external") or [] if x]
    if not (stdlib or local or external):
        return ""
    parts: list[str] = []
    if lang == "ko":
        if stdlib:
            parts.append(f"표준 {len(stdlib)}개")
        if local:
            preview = ", ".join(local[:6]) + (f" 외 {len(local) - 6}" if len(local) > 6 else "")
            parts.append(f"로컬 {len(local)}개({preview})")
        if external:
            preview = ", ".join(external[:6]) + (f" 외 {len(external) - 6}" if len(external) > 6 else "")
            parts.append(f"외부 {len(external)}개({preview})")
        return " · ".join(parts)
    if stdlib:
        parts.append(f"stdlib {len(stdlib)}")
    if local:
        preview = ", ".join(local[:6]) + (f" +{len(local) - 6}" if len(local) > 6 else "")
        parts.append(f"local {len(local)} ({preview})")
    if external:
        preview = ", ".join(external[:6]) + (f" +{len(external) - 6}" if len(external) > 6 else "")
        parts.append(f"external {len(external)} ({preview})")
    return " · ".join(parts)


def _format_child_references(refs: object, lang: str = "ko", indent: str = "    ") -> list[str]:
    if not isinstance(refs, list) or not refs:
        return []
    lines: list[str] = []
    for item in refs:
        if not isinstance(item, dict):
            continue
        ref = str(item.get("reference") or "").strip()
        line_no = item.get("line", "-")
        exists = bool(item.get("exists"))
        if lang == "ko":
            status = "파일 확인됨" if exists else "미확인/외부"
            lines.append(f"{indent}- {line_no}행 → {ref} [{status}]")
        else:
            status = "found" if exists else "missing/external"
            lines.append(f"{indent}- line {line_no} → {ref} [{status}]")
        children = item.get("children")
        if isinstance(children, list) and children:
            lines.extend(_format_child_references(children, lang=lang, indent=indent + "  "))
    return lines


def _format_severity_counts(severity_counts: object, lang: str = "ko") -> str:
    if not isinstance(severity_counts, dict):
        return ""
    if lang == "ko":
        labels = (
            ("high", "위험"),
            ("caution", "주의"),
            ("review", "검토 필요"),
            ("info", "정보(정상 관용)"),
        )
        parts = [
            f"{label} {int(severity_counts.get(key, 0))}건"
            for key, label in labels
            if int(severity_counts.get(key, 0) or 0) > 0
        ]
        return " · ".join(parts)
    labels = (
        ("high", "High"),
        ("caution", "Caution"),
        ("review", "Review"),
        ("info", "Info (benign)"),
    )
    parts = [
        f"{label} {int(severity_counts.get(key, 0))}"
        for key, label in labels
        if int(severity_counts.get(key, 0) or 0) > 0
    ]
    return " · ".join(parts)


def format_batch_finding_details(
    finding: dict[str, Any],
    lang: str = "ko",
) -> list[str]:
    """Describe review steps for external-command indicators."""
    if finding.get("category") != "external_command":
        return []
    line = finding.get("line", "-")
    raw_preview = finding.get("command_preview")
    if isinstance(raw_preview, str) and raw_preview:
        preview = redact_sensitive_values(raw_preview)
    elif lang != "ko":
        preview = "No preview available"
    else:
        preview = "미리보기 없음"
    raw_target = finding.get("execution_target")
    if isinstance(raw_target, str) and raw_target:
        target = redact_sensitive_values(raw_target)
    elif lang != "ko":
        target = "Unable to determine statically"
    else:
        target = "정적 패턴만으로 특정 불가"
    is_batch_call = _is_batch_script_target(raw_target)
    if lang != "ko":
        return [
            f"  - Location: line {line}",
            "  - Command type: "
            + (
                "Batch script invocation"
                if is_batch_call
                else "External program invocation"
            ),
            f"  - Command preview (recognized secrets redacted): {preview}",
            f"  - Execution target (estimated): {target}",
            "  - Risk classification: Review required",
            "  - Execution status: Not executed",
            "  - Recommendation: "
            + (
                "Review the called batch script and forwarded arguments."
                if is_batch_call
                else "Confirm the command's purpose and target."
            ),
        ]
    return [
        f"  - 발견 위치: {line}행",
        "  - 명령 종류: "
        + (
            "하위 배치 스크립트 호출"
            if is_batch_call
            else "외부 프로그램 호출"
        ),
        f"  - 명령 내용(민감정보 마스킹): {preview}",
        f"  - 실행 대상(추정): {target}",
        "  - 위험 분류: 검토 필요",
        "  - 실행 여부: 실행하지 않음",
        "  - 권장 조치: "
        + (
            "호출된 배치 스크립트의 내용과 전달 인수를 확인하세요."
            if is_batch_call
            else "명령의 목적과 실행 대상을 확인하세요."
        ),
    ]


def build_actionable_guidance(
    report: dict[str, Any],
    rea_data: dict[str, Any] | None = None,
    lang: str = "ko",
) -> str:
    """Build dual-audience (technical + plain 3-step) next-step guidance."""
    if lang != "ko":
        return _build_actionable_guidance_en(report)
    disclaimer = (
        "※ 책임 안내: 본 분석 결과와 권장 안내는 정적 지표 기반의 참고용 보조 정보이며, "
        "악성·정상 여부에 대한 보증이 아닙니다. 파일의 실행·삭제·차단·배포에 대한 최종 판단과 책임은 사용자에게 있습니다."
    )
    if "items" in report:
        flagged = report.get("app_flagged_count", report.get("flagged_count", 0))
        root_dir = str(report.get("root") or "-")
        items = report.get("app_items") or report.get("items", [])
        secret_files = [it.get("rel_path") for it in items if it.get("secret_count", 0) > 0]
        reasons: list[str] = []
        actions: list[str] = []
        if secret_files:
            reasons.append(
                f"• [Secret/Key Exposure] {len(secret_files)}개 파일에서 키·비밀번호·토큰 패턴이 탐지되었습니다.\n"
                f"  → 쉬운 설명: 소스나 설정 파일에 비밀번호나 API 키가 그대로 적혀 있어 외부에 유출될 수 있습니다."
            )
            actions.append("1) 외부 배포 전에 해당 키/비밀번호를 파일에서 지우고 환경변수나 별도 설정으로 분리하세요.")
        if flagged:
            non_info = [
                it for it in items
                if it.get("flags") not in (["양호"], ["신뢰 예외"], ["참고_평문_PY"], ["참고_모델_메타"])
            ]
            has_api_or_sec = any(
                it.get("risk_score", 0) > 0
                or it.get("security_hint_count", 0) > 0
                or it.get("net_count", 0) > 0
                or any("VBS" in f or "저엔트로피" in f for f in (it.get("flags") or []))
                for it in non_info
            )
            has_large_py = any(
                "평문_PY_대용량" in (it.get("flags") or [])
                for it in non_info
            )
            if has_api_or_sec and has_large_py:
                reason_desc = "위험 API·보안 키워드 또는 대용량 평문 코드(64 KiB 초과)가 포함된 파일이 있습니다."
            elif has_api_or_sec:
                reason_desc = "위험 API, 보안 키워드, 네트워크 문자열 또는 오탐 주의 패턴이 포함된 파일이 있습니다."
            else:
                reason_desc = "64 KiB를 초과하는 대용량 평문 Python 소스 파일이 있습니다."
            reasons.append(
                f"• [Flagged Files: {flagged}건] {reason_desc}\n"
                f"  → 쉬운 설명: 정상 코드일 수도 있지만 배포 전 불필요한 노출이나 오탐 가능성이 없는지 확인이 필요합니다."
            )
            step_no = len(actions) + 1
            actions.append(
                f"{step_no}) '폴더 일괄 점검' 탭에서 '주의'로 표시된 파일만 골라 실제 필요한 파일인지 확인하세요."
            )
        elif not report.get("incomplete"):
            info_cnt = report.get("app_info_count", 0)
            info_note = f" (참고용 평문 .py {info_cnt}건 제외)" if info_cnt else ""
            reasons.append(
                f"• [Clean Audit] 시크릿 노출이나 주요 위험 플래그가 발견되지 않았습니다{info_note}.\n"
                "  → 쉬운 설명: 현재 점검 기준으로는 배포에 문제가 될 만한 흔적이 보이지 않습니다."
            )
            actions.append("1) 필요 시 '저장' 버튼으로 점검 결과를 보관하고 배포를 진행하세요.")
        rel_chk = report.get("release_checks")
        if isinstance(rel_chk, dict):
            lic_txt = "있음" if rel_chk.get("has_license") else "누락"
            dep_txt = "있음" if rel_chk.get("has_dependency_manifest") else "누락"
            scan_note = (
                " — 0개 스캔 기준(미검사 포함)"
                if report.get("incomplete") and report.get("scanned_count", 0) == 0
                else ""
            )
            reasons.append(
                f"• [배포 누락 체크] 라이선스 파일({lic_txt}) · 의존성 명세({dep_txt}){scan_note}"
            )
            if not scan_note and (not rel_chk.get("has_license") or not rel_chk.get("has_dependency_manifest")):
                missing_items = []
                if not rel_chk.get("has_license"):
                    missing_items.append("라이선스 파일(LICENSE)")
                if not rel_chk.get("has_dependency_manifest"):
                    missing_items.append("의존성 명세(requirements.txt 등)")
                step_no = len(actions) + 1
                actions.append(
                    f"{step_no}) 배포 전 누락된 {', '.join(missing_items)} 포함 여부를 확인하세요."
                )
        if report.get("incomplete"):
            errs = report.get("errors", [])
            reasons.append(
                f"• [검사 미완료] 읽기·분석 실패 {len(errs)}건"
                f"{', 검사 개수 제한 도달' if report.get('truncated') else ''}."
            )
            if not actions:
                err_blob = " ".join(str(e.get("error", "")) for e in errs if isinstance(e, dict)).lower()
                if any(k in err_blob for k in ("exceed", "limit", "mib", "size")):
                    actions.append(
                        "1) [용량 상한 초과] 제어판에서 '한도(MiB)'를 높이거나 '모든 제한 없음'으로 재점검하세요."
                    )
                    actions.append(
                        "2) [대용량 설치기] 설치기 파일은 '파일 분석 → 작업 ▾ → 설치기·압축 내부 추출 후 폴더 점검'으로 안전 추출 뒤 검사하세요."
                    )
                else:
                    actions.append(
                        "1) [접근·잠금 확인] 미검사 파일의 읽기 권한, 경로 길이 또는 다른 프로세스 점유 여부를 확인한 뒤 다시 점검하세요."
                    )
                    actions.append(
                        "2) [잠긴 파일 점검] 계속 접근이 거부되면 '잠긴 파일 관리'에서 점유 프로세스와 차단 원인을 확인하세요."
                    )
            actions.append("※ 미검사 항목을 확인하고 재검사하기 전에는 안전하다고 판단하지 마세요.")
        return "\n".join([
            "=== [권장 다음 단계 — 전문가 지표 + 일반 사용자 안내] ===",
            "1. 왜 탐지되었나요? (원인)",
            *reasons,
            "",
            f"2. 어디에 있나요? (위치)\n• 점검 대상 폴더: {root_dir}"
            + (f"\n• 시크릿 의심 파일 예시: {', '.join(str(x) for x in secret_files[:5])}" if secret_files else ""),
            "",
            "3. 어떻게 대응하나요? (실행 방법)",
            *actions,
            "",
            disclaimer,
        ])

    if report.get("kind") == "local_pc_audit":
        diff = report.get("baseline_diff") or {}
        exposed = report.get("exposed_ports_count", 0)
        new_ports = diff.get("new_exposed_ports", [])
        new_reg = diff.get("new_startup_registry", [])
        new_files = diff.get("new_startup_files", [])
        reasons = []
        actions = []
        if new_ports or new_reg or new_files:
            reasons.append(
                f"• [Baseline Diff] 기준선 대비 신규 외부 포트 {len(new_ports)}개, 시작 레지스트리 {len(new_reg)}개, Startup 파일 {len(new_files)}개가 추가되었습니다.\n"
                "  → 쉬운 설명: 이전에 저장해 둔 정상 PC 상태와 달리, 새로 켜지는 프로그램이나 외부 접속 통로가 생겼습니다."
            )
            actions.append("1) '내 PC 점검' 탭에서 신규 항목의 PID와 실행 파일 경로를 확인하세요.")
            actions.append("2) 본인이 설치한 프로그램이 아니라면 작업 관리자/방화벽에서 중지·차단하고 파일을 별도 분석하세요.")
        elif exposed > 0:
            reasons.append(
                f"• [Listening Ports: 0.0.0.0/:: ({exposed}개)] 외부 네트워크에서 접근 가능한 열린 포트가 있습니다.\n"
                "  → 쉬운 설명: 내 PC가 외부 요청을 받을 수 있도록 포트를 열어두고 있습니다(정상 서비스일 수도 있습니다)."
            )
            actions.append("1) '내 PC 점검' 탭에서 각 포트의 프로세스 이름을 확인하고, 필요 없는 프로그램은 종료하세요.")
            actions.append("2) 현재 상태가 정상이라면 'PC 기준선 저장'을 눌러 다음부터 새로 바뀐 것만 확인하세요.")
        else:
            reasons.append(
                "• [Clean PC Baseline] 특이한 외부 바인딩 포트나 신규 시작 항목이 보이지 않습니다.\n"
                "  → 쉬운 설명: 현재 점검 범위 안에서는 의심스러운 변화가 없습니다."
            )
            actions.append("1) 주기적으로 'PC 점검'을 돌려 변경 여부를 확인하세요.")
        return "\n".join([
            "=== [권장 다음 단계 — 전문가 지표 + 일반 사용자 안내] ===",
            "1. 왜 탐지되었나요? (원인)",
            *reasons,
            "",
            "2. 어디에 있나요? (위치)\n• 내 PC (리스닝 포트 · 레지스트리 Run · Startup 폴더 · Downloads · 예약 작업)",
            "",
            "3. 어떻게 대응하나요? (실행 방법)",
            *actions,
            "",
            disclaimer,
        ])

    # Single file analysis
    target_path = str(report.get("file") or "-")
    sha256 = str(report.get("sha256") or "-")
    overall = compute_overall_triage_summary(report)
    risk_exp = explain_triage_risk(report, rea_data)
    packer = report.get("packer") or {}
    likely_packed = bool(packer.get("likely_packed"))
    entropy = packer.get("entropy", "-")
    signed = risk_exp["signed"]
    stages = (report.get("pipeline") or {}).get("stages") or []
    skipped_by_profile = [
        st["name"].upper()
        for st in stages
        if st.get("status") == "skipped"
    ]
    incomplete = [
        st["name"].upper()
        for st in stages
        if st.get("status") not in {"ok", "not_applicable", "skipped"}
    ]

    reasons = []
    actions = []
    reasons.append(
        f"• [정적 분석 상태: {overall['analysis_status_label']}] "
        "적용 가능한 검사별 상태를 아래 실행 경과에서 확인하세요."
    )
    if overall["analysis_status"] == "complete":
        reasons.append(
            "  → 완료는 적용 가능한 정적 검사가 종료됐다는 뜻이며, "
            "안전 보장이나 실행 동작 확인을 뜻하지 않습니다."
        )
    not_applicable = [
        st["name"].upper()
        for st in stages
        if st.get("status") == "not_applicable"
    ]
    if not_applicable:
        reasons.append(
            f"• [해당 없음] {', '.join(not_applicable)}: "
            "파일 형식상 적용 대상이 아닙니다."
        )
    non_pe_file = is_unsupported_extension(
        Path(target_path).suffix.lower(), NON_PE_EXTENSIONS
    )
    if non_pe_file:
        reasons.append(
            "• [해당 없음] ASLR / DEP / CFG는 PE 실행 파일이 아니므로 검사 대상이 아닙니다."
        )
    if skipped_by_profile:
        reasons.append(
            f"• [경량 모드 — 선택 검사 생략] {', '.join(skipped_by_profile)} 도구는 제어판 설정에 의해 생략되었습니다."
        )
    if incomplete:
        reasons.append(
            f"• [검사 미완료] {', '.join(incomplete)} 단계는 결과를 확인할 수 없습니다."
        )
    source_result = report.get("source_inspection")
    if isinstance(source_result, dict):
        if source_result.get("status") == "ok":
            source_counts = source_result.get("counts") or {}
            if not isinstance(source_counts, dict):
                source_counts = {}
            counts_text = ", ".join(
                f"{name} {count}건"
                for name, count in sorted(source_counts.items())
            ) or "탐지 항목 없음"
            sev_text = _format_severity_counts(source_result.get("severity_counts"), lang="ko")
            benign_items = [
                f"{item.get('line', '-')}행 {item.get('detail', '-')}"
                for item in source_result.get("findings") or []
                if item.get("likely_benign")
            ]
            source_lines = [
                "• [Python 소스 정적 분석] AST 기반 검사 완료. "
                "파일을 import하거나 실행하지 않았습니다.",
                f"  → 점검 항목 결과: {counts_text}",
            ]
            if sev_text:
                source_lines.append(f"  → 근거 등급 분포: {sev_text}")
            dep_text = _format_python_dependencies(source_result.get("dependencies"), lang="ko")
            if dep_text:
                source_lines.append(f"  → 의존성 분류: {dep_text}")
            if benign_items:
                preview = ", ".join(benign_items[:5])
                if len(benign_items) > 5:
                    preview += f" 외 {len(benign_items) - 5}건"
                source_lines.append(f"  → 정상 관용(오탐 낮음): {preview}")
            reasons.append("\n".join(source_lines))
        else:
            source_error = source_result.get(
                "error",
                source_result.get("status", "unknown"),
            )
            reasons.append(f"• [Python 소스 정적 분석 미완료] {source_error}")
    batch_result = report.get("batch_inspection")
    if isinstance(batch_result, dict):
        if batch_result.get("status") == "ok":
            batch_counts = _batch_display_counts(batch_result)
            category_labels = {
                "powershell_execution": "PowerShell 실행",
                "external_command": "외부 명령 실행",
                "batch_script_call": "하위 배치 스크립트 호출",
                "network_download": "네트워크/다운로드",
                "system_configuration_change": "방화벽·서비스·시스템 설정 변경",
                "admin_privilege": "관리자 권한 확인/요청",
                "file_delete_or_overwrite": "파일 삭제·덮어쓰기",
                "hardcoded_secret": "하드코딩된 비밀정보",
            }
            batch_summary = ", ".join(
                f"{category_labels.get(name, name)} {count}건"
                for name, count in sorted(batch_counts.items())
            ) or "검사한 위험 패턴과 일치 항목 없음"
            batch_sev = _format_severity_counts(batch_result.get("severity_counts"), lang="ko")
            batch_msg = (
                "• [배치 파일 정적 검사] 실행 없이 알려진 명령 패턴만 "
                "검사했습니다.\n"
                f"  → 결과: {batch_summary}"
            )
            if batch_sev:
                batch_msg += f"\n  → 근거 등급 분포: {batch_sev}"
            child_lines = _format_child_references(batch_result.get("child_references"), lang="ko")
            if child_lines:
                batch_msg += "\n  → 하위 호출 연결(정적 추적):\n" + "\n".join(child_lines)
            reasons.append(batch_msg)
            for finding in batch_result.get("findings") or []:
                details = format_batch_finding_details(finding)
                if details:
                    reasons.append(
                        "  → 외부 명령 실행 상세:\n" + "\n".join(details)
                    )
        else:
            batch_error = batch_result.get(
                "error",
                batch_result.get("status", "unknown"),
            )
            reasons.append(f"• [배치 파일 정적 검사 미완료] {batch_error}")
    if overall["yara_matches"] > 0:
        reasons.append(
            f"• [YARA Match: {overall['yara_matches']}건] 지정된 YARA 시그니처 룰과 일치했습니다.\n"
            "  → 쉬운 설명: 이미 알려진 악성·의심 파일의 특징(패턴)과 똑같은 부분이 발견되었습니다."
        )
    if risk_exp["breakdown"] or overall["capa_rules"] > 0 or overall["floss_obfuscated"] > 0:
        score_text = f"{overall['risk_score']}점" if overall["risk_score"] is not None else "-"
        breakdown_str = "; ".join(
            f"{b['label']} {b['count']}건({b['delta']:+d}: {', '.join(b['items'][:5])})"
            for b in risk_exp["breakdown"]
        )
        detail_line = f"  → 점수 산정 근거: {breakdown_str}" if breakdown_str else ""
        attck_line = (
            f"\n  → CAPA ATT&CK: {', '.join(risk_exp['capa_attck'][:5])}"
            if risk_exp["capa_attck"]
            else ""
        )
        reasons.append(
            f"• [Capability / Risk API] Decepticon 위험점수 {score_text}, "
            f"CAPA 탐지 {overall['capa_rules']}건, FLOSS 난독화 문자열 {overall['floss_obfuscated']}건.\n"
            + (detail_line + attck_line if detail_line or attck_line else "  → 쉬운 설명: 인터넷 통신, 파일 수정, 다른 프로그램 실행 등 민감한 기능이 들어 있습니다.")
        )
    if likely_packed:
        stub_hint = (
            "  → 쉬운 설명: UPX 등 패킹 언패커 스텁에서 흔히 쓰이는 동적 로딩 API가 감지되었으며, 패킹으로 인해 내부 실제 코드는 정적 분석에서 가려져 있습니다."
            if risk_exp["packer_stub_likely"]
            else "  → 쉬운 설명: 파일 내부가 압축/암호화되어 있어 정적 분석만으로는 실제 동작을 100% 보기 어렵습니다."
        )
        reasons.append(
            f"• [Likely Packed / Entropy: {entropy}] 파일이 압축되거나 암호화(패킹)되었을 가능성이 높습니다.\n"
            + stub_hint
        )
    if risk_exp["capa_packer_limited"]:
        reasons.append(
            "• [CAPA 패킹 제한] CAPA가 패킹으로 인해 실제 내부 기능 대신 언패커 스텁 위주로만 분석했습니다(언패킹 후 재분석 시 상세 확인 가능)."
        )
    if signed is True:
        reasons.append(
            "• [Signed Binary] 코드 서명(Authenticode/인증서 테이블)이 확인되었습니다.\n"
            "  → 쉬운 설명: 공식 서명이 있는 정상 유틸리티일 가능성도 높으므로 게시자/출처를 함께 확인하세요."
        )
    elif signed is False:
        reasons.append(
            "• [Unsigned Binary] 유효한 디지털 서명(Authenticode)이 확인되지 않았습니다.\n"
            "  → 쉬운 설명: 누가 만든 파일인지 공식 서명이 없어 출처 확인이 필요합니다."
        )
    if "pe_overlay" in report:
        ov = report["pe_overlay"]
        yara_ran = any(
            st.get("name") == "yara" and st.get("status") == "ok"
            for st in stages
        )
        overlay_scope = (
            "Overlay 포함 전체 파일로 YARA·해시·서명을 검증했습니다."
            if yara_ran
            else "Overlay 포함 전체 파일로 해시·서명을 검증했습니다(YARA는 실행되지 않음)."
        )
        reasons.append(
            f"• [대용량 PE 분리 분석] 전체 {ov.get('original_size_bytes', 0) / (1024 * 1024):.1f} MiB 중 "
            f"PE 코어({ov.get('pe_core_size_bytes', 0) / (1024 * 1024):.2f} MiB)로 정적/행위 분석을 수행하고, "
            f"{overlay_scope}"
        )
    if "model_inspection" in report:
        mi = report["model_inspection"]
        findings = "; ".join(mi.get("findings") or [])
        reasons.append(
            f"• [AI 모델 정적 점검: {mi.get('format', '-')}] 실행/역직렬화 없이 헤더·메타데이터·Opcode를 검사했습니다.\n"
            f"  → 점검 결과: {findings}"
        )
    if not reasons and overall["severity"] == "unknown":
        reasons.append("• [검사 미완료] 일부 분석이 완료되지 않아 안전 여부를 판단할 수 없습니다.")
    elif not reasons:
        reasons.append(
            "• [Low Static Signal] 현재 실행된 도구 기준에서 뚜렷한 악성 패턴이나 고위험 API 조합이 탐지되지 않았습니다.\n"
            "  → 쉬운 설명: 겉으로 드러난 위험 흔적은 적지만, 출처가 확실한 파일인지 한 번 더 확인하세요."
        )

    if overall["severity"] == "high":
        lightweight_low_signal = (
            bool(skipped_by_profile)
            and (overall["risk_score"] is None or overall["risk_score"] < 40)
            and overall["yara_matches"] == 0
            and overall["capa_rules"] == 0
        )
        if lightweight_low_signal:
            actions.append("1) [검토 권장] 출처·해시 확인 후 격리/검토 권장 (경량 모드 기준 고위험 시그니처는 없으나 무서명 또는 패킹 단서가 있습니다).")
            actions.append("2) [추가 검증] 필요 시 [제어판]에서 CAPA·FLOSS·YARA를 켜고 '기존 결과 AI 분석' 또는 재분석으로 심층 확인하세요.")
        else:
            actions.append("1) [실행 금지] 이 파일을 더블클릭해 실행하지 마세요.")
            actions.append("2) [위치 확인 및 격리] '작업 ▾ → 파일 위치 열기'로 위치를 확인한 뒤, 출처가 불분명하면 삭제하거나 격리 폴더로 옮기세요.")
            actions.append("3) [추가 확인] '작업 ▾ → SHA-256 복사'로 평판을 조회하거나, 전문가 심층 분석이 필요하면 '워크스페이스 복사'를 이용하세요.")
    elif (
        isinstance(batch_result, dict)
        and batch_result.get("status") == "ok"
        and overall["batch_findings"] > 0
    ):
        actions.append(
            "1) 보고서의 BAT 검사 결과와 줄 번호를 확인하고, "
            "실행할 명령과 파일 출처를 검토하세요."
        )
        actions.append(
            "2) 배치 파일은 실행하지 않았으므로, 실행 시 동작은 "
            "검증되지 않았습니다."
        )
    elif overall["severity"] == "medium":
        actions.append("1) [실행 보류] 공식 배포처에서 받은 파일이 맞는지 먼저 확인하세요.")
        actions.append("2) [정밀 확인] 백신(Windows Defender 등) 정밀 검사를 돌리거나, '저장'으로 보고서를 보관하세요.")
    elif overall["severity"] == "unknown":
        actions.append("1) 검사가 완료되지 않았습니다. 실행을 보류하고 미완료 단계를 확인하세요.")
    elif isinstance(batch_result, dict) and batch_result.get("status") == "ok":
        actions.append(
            "1) 적용 가능한 기본 검사는 완료됐지만, 배치 파일은 실행하지 "
            "않았습니다. 출처와 실행 명령을 확인하세요."
        )
    else:
        actions.append("1) 현재 지표는 양호하지만, 인터넷에서 방금 받은 파일이라면 출처를 확인한 뒤 실행하세요.")

    if incomplete:
        actions.append(f"※ 참고: {', '.join(incomplete)} 도구가 완료되지 않았습니다. 전체 검사가 필요하면 [제어판]에서 경로·룰을 확인한 뒤 다시 실행하세요.")

    mode_note = "임시 복사본 안전 분석" if report.get("analysis_mode") == "safe_copy" else "읽기 전용 분석"
    dev_checklist = build_developer_release_checklist(
        report,
        rea_data,
    )["formatted_text"]
    return "\n".join([
        "=== [권장 다음 단계 — 전문가 지표 + 일반 사용자 안내] ===",
        "1. 왜 탐지되었나요? (원인)",
        *reasons,
        "",
        f"2. 어디에 있나요? (위치 · {mode_note})",
        f"• 파일 위치: {target_path}",
        f"• SHA-256: {sha256}",
        "",
        "3. 어떻게 대응하나요? (실행 방법)",
        *actions,
        "",
        dev_checklist,
        *(
            ["최종 결과: 적용 가능한 검사 결과를 기준으로 판단하며, 실행 시 동작은 확인되지 않았습니다."]
            if isinstance(source_result, dict) or isinstance(batch_result, dict)
            else []
        ),
        *(
            ["", format_report_diff(report["previous_diff"], lang="ko")]
            if isinstance(report.get("previous_diff"), dict)
            else []
        ),
        "",
        disclaimer,
    ])


def _build_actionable_guidance_en(report: dict[str, Any]) -> str:
    disclaimer = (
        "※ Disclaimer: These static indicators and guidance are advisory only and do not guarantee "
        "safety or malice. Final decisions and responsibility for executing, deleting, blocking, or "
        "distributing files rest solely with the user."
    )
    if "items" in report:
        flagged = report.get("app_flagged_count", report.get("flagged_count", 0))
        root_dir = str(report.get("root") or "-")
        items = report.get("app_items") or report.get("items", [])
        secret_files = [it.get("rel_path") for it in items if it.get("secret_count", 0) > 0]
        reasons: list[str] = []
        actions: list[str] = []
        if secret_files:
            reasons.append(
                f"• [Secret/Key Exposure] Key/password/token patterns detected in {len(secret_files)} file(s).\n"
                "  → Plain explanation: Secrets written directly in code or config files can leak if shared."
            )
            actions.append("1) Remove exposed keys/passwords before distribution and move them to environment variables.")
        if flagged:
            reasons.append(
                f"• [Flagged Files: {flagged}] Files contain risky APIs, high entropy, or security keywords.\n"
                "  → Plain explanation: These may be normal code or potential false positives/exposures needing review."
            )
            actions.append("2) Review flagged items in the Folder Audit tab to confirm they are expected.")
        elif not report.get("incomplete"):
            reasons.append(
                "• [Clean Audit] No exposed secrets or major risk flags were found.\n"
                "  → Plain explanation: No obvious distribution blockers were detected in this scan."
            )
            actions.append("1) Save the audit report if needed before release.")
        if report.get("incomplete"):
            reasons.append(
                f"• [Incomplete audit] {len(report.get('errors', []))} file(s) could not be analyzed"
                f"{'; file limit reached' if report.get('truncated') else ''}."
            )
            actions.append("※ Review unscanned items and rerun before treating this folder as safe.")
        return "\n".join([
            "=== [Recommended Next Steps — Technical + User Guidance] ===",
            "1. Why was this flagged?",
            *reasons,
            "",
            f"2. Where is it?\n• Folder: {root_dir}"
            + (f"\n• Example secret files: {', '.join(str(x) for x in secret_files[:5])}" if secret_files else ""),
            "",
            "3. How should I respond?",
            *actions,
            "",
            disclaimer,
        ])

    if report.get("kind") == "local_pc_audit":
        diff = report.get("baseline_diff") or {}
        exposed = report.get("exposed_ports_count", 0)
        new_ports = diff.get("new_exposed_ports", [])
        new_reg = diff.get("new_startup_registry", [])
        new_files = diff.get("new_startup_files", [])
        reasons = []
        actions = []
        if new_ports or new_reg or new_files:
            reasons.append(
                f"• [Baseline Diff] {len(new_ports)} new external port(s), {len(new_reg)} startup registry item(s), "
                f"and {len(new_files)} startup file(s) added.\n"
                "  → Plain explanation: New auto-start entries or external network listeners appeared since your saved baseline."
            )
            actions.append("1) Check the PID and executable path in the Local PC Audit tab.")
            actions.append("2) If unfamiliar, stop or block the program and inspect the file separately.")
        elif exposed > 0:
            reasons.append(
                f"• [Listening Ports: 0.0.0.0/:: ({exposed})] Open ports are reachable from the network.\n"
                "  → Plain explanation: Services on this PC are accepting external connections."
            )
            actions.append("1) Verify each listening process in Local PC Audit and close unneeded services.")
            actions.append("2) Save a PC baseline if the current state is expected.")
        else:
            reasons.append(
                "• [Clean PC Baseline] No unusual external ports or new startup items found.\n"
                "  → Plain explanation: No suspicious changes were detected in this quick check."
            )
            actions.append("1) Run periodic PC audits to track future changes.")
        return "\n".join([
            "=== [Recommended Next Steps — Technical + User Guidance] ===",
            "1. Why was this flagged?",
            *reasons,
            "",
            "2. Where is it?\n• Local PC (Listening ports · Run registry · Startup folder · Downloads · Scheduled tasks)",
            "",
            "3. How should I respond?",
            *actions,
            "",
            disclaimer,
        ])

    target_path = str(report.get("file") or "-")
    sha256 = str(report.get("sha256") or "-")
    overall = compute_overall_triage_summary(report)
    packer = report.get("packer") or {}
    likely_packed = bool(packer.get("likely_packed"))
    entropy = packer.get("entropy", "-")
    rea_summary = report.get("rea") or {}
    signed = (rea_summary.get("certificates") or {}).get("signed") if rea_summary.get("available") else None
    stages = (report.get("pipeline") or {}).get("stages") or []
    skipped_by_profile = [
        st["name"].upper()
        for st in stages
        if st.get("status") == "skipped"
    ]
    incomplete = [
        st["name"].upper()
        for st in stages
        if st.get("status") not in {"ok", "not_applicable", "skipped"}
    ]

    reasons = []
    actions = []
    status_label = {
        "complete": "Complete",
        "partial": "Partially complete",
        "not_applicable": "Not applicable",
        "failed": "Failed",
        "not_inspected": "Not inspected",
    }.get(overall["analysis_status"], "Not inspected")
    reasons.append(
        f"• [Static analysis status: {status_label}] "
        "Review each applicable stage in the pipeline results."
    )
    if overall["analysis_status"] == "complete":
        reasons.append(
            "  → Complete means applicable static checks finished; it does "
            "not guarantee safety or verify runtime behavior."
        )
    not_applicable = [
        st["name"].upper()
        for st in stages
        if st.get("status") == "not_applicable"
    ]
    if not_applicable:
        reasons.append(
            f"• [Not applicable] {', '.join(not_applicable)}: "
            "these checks do not apply to this file format."
        )
    if is_unsupported_extension(
        Path(target_path).suffix.lower(), NON_PE_EXTENSIONS
    ):
        reasons.append(
            "• [Not applicable] ASLR / DEP / CFG checks require "
            "a PE executable."
        )
    if skipped_by_profile:
        reasons.append(
            "• [Lightweight mode — selected checks skipped] "
            f"{', '.join(skipped_by_profile)} skipped per control panel settings."
        )
    if incomplete:
        reasons.append(
            "• [Incomplete] Results are unavailable for: "
            f"{', '.join(incomplete)}."
        )
    source_result = report.get("source_inspection")
    if isinstance(source_result, dict):
        if source_result.get("status") == "ok":
            sev_text = _format_severity_counts(source_result.get("severity_counts"), lang="en")
            src_msg = (
                "• [Python source static analysis] AST checks completed "
                "without importing or executing the file."
            )
            if sev_text:
                src_msg += f"\n  → Severity breakdown: {sev_text}"
            dep_text = _format_python_dependencies(source_result.get("dependencies"), lang="en")
            if dep_text:
                src_msg += f"\n  → Dependencies: {dep_text}"
            reasons.append(src_msg)
        else:
            source_error = source_result.get(
                "error",
                source_result.get("status", "unknown"),
            )
            reasons.append(
                f"• [Python source analysis incomplete] {source_error}"
            )
    batch_result = report.get("batch_inspection")
    if isinstance(batch_result, dict):
        if batch_result.get("status") == "ok":
            batch_counts = _batch_display_counts(batch_result)
            category_labels = {
                "powershell_execution": "PowerShell execution",
                "external_command": "external command",
                "batch_script_call": "child batch script invocation",
                "network_download": "network/download",
                "system_configuration_change": "system configuration change",
                "admin_privilege": "administrator privilege",
                "file_delete_or_overwrite": "file deletion/overwrite",
                "hardcoded_secret": "hardcoded secret",
            }
            batch_summary = ", ".join(
                f"{category_labels.get(name, name)} {count}"
                for name, count in sorted(batch_counts.items())
            ) or "no known command patterns matched"
            batch_sev = _format_severity_counts(batch_result.get("severity_counts"), lang="en")
            batch_msg = (
                "• [Batch script static inspection] Known command patterns "
                "were checked without executing the script.\n"
                f"  → Result: {batch_summary}"
            )
            if batch_sev:
                batch_msg += f"\n  → Severity breakdown: {batch_sev}"
            child_lines = _format_child_references(batch_result.get("child_references"), lang="en")
            if child_lines:
                batch_msg += "\n  → Child script references (static trace):\n" + "\n".join(child_lines)
            reasons.append(batch_msg)
            for finding in batch_result.get("findings") or []:
                details = format_batch_finding_details(finding, lang="en")
                if details:
                    reasons.append(
                        "  → External command details:\n" + "\n".join(details)
                    )
        else:
            batch_error = batch_result.get(
                "error",
                batch_result.get("status", "unknown"),
            )
            reasons.append(
                f"• [Batch script inspection incomplete] {batch_error}"
            )
    if overall["yara_matches"] > 0:
        reasons.append(
            f"• [YARA Match: {overall['yara_matches']}] Matched configured YARA signature rules.\n"
            "  → Plain explanation: Patterns known from suspicious or malicious files were found."
        )
    if likely_packed:
        reasons.append(
            f"• [Likely Packed / Entropy: {entropy}] File may be compressed or encrypted (packed).\n"
            "  → Plain explanation: Hidden contents limit what static analysis can see."
        )
    if overall["capa_rules"] > 0 or (overall["risk_score"] is not None and overall["risk_score"] >= 5):
        reasons.append(
            f"• [Capability / Risk API] Decepticon risk {overall['risk_score'] if overall['risk_score'] is not None else '-'}, "
            f"CAPA {overall['capa_rules']}, FLOSS obfuscated {overall['floss_obfuscated']}.\n"
            "  → Plain explanation: Contains sensitive capabilities such as network, file, or process control."
        )
    if signed is False:
        reasons.append(
            "• [Unsigned Binary] No valid Authenticode signature detected.\n"
            "  → Plain explanation: Publisher identity is unverified; confirm the download source."
        )
    if not reasons and overall["severity"] == "unknown":
        reasons.append("• [Incomplete analysis] Safety cannot be determined because analysis did not complete.")
    elif not reasons:
        reasons.append(
            "• [Low Static Signal] No strong malicious pattern or high-risk API combination detected.\n"
            "  → Plain explanation: Static indicators look quiet, but always verify unknown sources."
        )

    if overall["severity"] == "high":
        lightweight_low_signal = (
            bool(skipped_by_profile)
            and (overall["risk_score"] is None or overall["risk_score"] < 40)
            and overall["yara_matches"] == 0
            and overall["capa_rules"] == 0
        )
        if lightweight_low_signal:
            actions.append("1) [Review Recommended] Verify publisher/hash and quarantine or review before running.")
            actions.append("2) [Deeper Scan] Enable CAPA/FLOSS/YARA in Control Panel if deeper verification is needed.")
        else:
            actions.append("1) [Do Not Run] Avoid double-clicking or executing this file.")
            actions.append("2) [Locate & Quarantine] Use 'Actions ▾ → Open File Location', then delete or quarantine if untrusted.")
            actions.append("3) [Verify] Copy SHA-256 for reputation lookup or copy to Decepticon workspace for deeper review.")
    elif (
        isinstance(batch_result, dict)
        and batch_result.get("status") == "ok"
        and overall["batch_findings"] > 0
    ):
        actions.append(
            "1) Review the reported batch line numbers and confirm the "
            "purpose and target of each command."
        )
    elif overall["severity"] == "medium":
        actions.append("1) [Hold Execution] Confirm the file came from an official, trusted publisher.")
        actions.append("2) [Scan Further] Run an antivirus full scan and save this report for reference.")
    elif overall["severity"] == "unknown":
        actions.append("1) Analysis is incomplete. Hold execution and check the incomplete stages.")
    else:
        actions.append("1) Indicators are low-risk, but verify the source before running downloaded files.")

    if incomplete:
        actions.append(f"※ Note: {', '.join(incomplete)} did not complete. Configure paths/rules in Control Panel to re-run.")

    mode_note = "Safe Copy Analysis" if report.get("analysis_mode") == "safe_copy" else "Read-Only Analysis"
    return "\n".join([
        "=== [Recommended Next Steps — Technical + User Guidance] ===",
        "1. Why was this flagged?",
        *reasons,
        "",
        f"2. Where is it? ({mode_note})",
        f"• File path: {target_path}",
        f"• SHA-256: {sha256}",
        "",
        "3. How should I respond?",
        *actions,
        *(
            [
                "Final result: based on applicable checks only; "
                "runtime behavior was not verified."
            ]
            if isinstance(source_result, dict) or isinstance(batch_result, dict)
            else []
        ),
        *(
            ["", format_report_diff(report["previous_diff"], lang="en")]
            if isinstance(report.get("previous_diff"), dict)
            else []
        ),
        "",
        disclaimer,
    ])


def load_trusted_hashes(path: Path | None = None) -> dict[str, dict[str, str]]:
    target = path or TRUSTED_HASHES_PATH
    try:
        if target.is_file():
            data = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def save_trusted_hashes(entries: dict[str, dict[str, str]], path: Path | None = None) -> None:
    target = path or TRUSTED_HASHES_PATH
    write_atomic_bytes(target, json.dumps(entries, ensure_ascii=False, indent=2).encode("utf-8"))


def is_trusted_hash(sha256: str, path: Path | None = None) -> bool:
    key = sha256.strip().lower()
    return bool(key) and key in load_trusted_hashes(path)


def toggle_trusted_hash(sha256: str, label: str = "", path: Path | None = None) -> bool:
    key = sha256.strip().lower()
    if not key:
        raise ValueError("SHA-256 hash is required.")
    entries = load_trusted_hashes(path)
    if key in entries:
        del entries[key]
        save_trusted_hashes(entries, path)
        return False
    entries[key] = {
        "label": label,
        "added_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    save_trusted_hashes(entries, path)
    return True


def load_trusted_publishers(path: Path | None = None) -> dict[str, dict[str, str]]:
    target = path or TRUSTED_PUBLISHERS_PATH
    try:
        if target.is_file():
            data = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def save_trusted_publishers(entries: dict[str, dict[str, str]], path: Path | None = None) -> None:
    target = path or TRUSTED_PUBLISHERS_PATH
    write_atomic_bytes(target, json.dumps(entries, ensure_ascii=False, indent=2).encode("utf-8"))


def extract_verified_authenticode_thumbprint(report: dict[str, Any]) -> tuple[str, str]:
    """Return (thumbprint_upper, subject) only when Authenticode signature is verified valid."""
    rea = report.get("rea") or {}
    certs_block = rea.get("certificates") if isinstance(rea, dict) else None
    if not isinstance(certs_block, dict):
        checks = rea.get("checks") if isinstance(rea, dict) else None
        if isinstance(checks, dict):
            certs_block = checks.get("inspect-pe-certificates")
    if not isinstance(certs_block, dict) or not certs_block.get("authenticode_verified"):
        return "", ""
    for cert in certs_block.get("certificates") or []:
        if isinstance(cert, dict):
            thumb = str(cert.get("Thumbprint") or cert.get("thumbprint") or "").strip().upper()
            subj = str(cert.get("Subject") or cert.get("subject") or "").strip()
            if thumb:
                return thumb, subj
    return "", ""


def is_trusted_publisher(report: dict[str, Any], path: Path | None = None) -> bool:
    thumb, _subj = extract_verified_authenticode_thumbprint(report)
    return bool(thumb) and thumb in load_trusted_publishers(path)


def toggle_trusted_publisher(thumbprint: str, subject: str = "", path: Path | None = None) -> bool:
    key = thumbprint.strip().upper()
    if not key:
        raise ValueError("Verified certificate thumbprint is required.")
    entries = load_trusted_publishers(path)
    if key in entries:
        del entries[key]
        save_trusted_publishers(entries, path)
        return False
    entries[key] = {
        "subject": subject,
        "added_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    save_trusted_publishers(entries, path)
    return True


def _find_7z_executable() -> Path | None:
    for candidate in (
        shutil.which("7z"),
        shutil.which("7za"),
        r"C:\Program Files\7-Zip\7z.exe",
        r"C:\Program Files (x86)\7-Zip\7z.exe",
    ):
        if candidate:
            p = Path(candidate)
            if p.is_file():
                return p
    return None


def extract_archive_for_inspection(
    target: Path,
    dest_dir: Path | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Safely extract installer/archive payloads without executing them for folder inspection."""
    import zipfile

    if not target.is_file():
        return {"status": "error", "summary": f"Target not found: {target}"}
    out_dir = dest_dir or Path(
        tempfile.mkdtemp(prefix=f"triage-extract-{target.stem[:18]}-")
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    out_resolved = out_dir.resolve()
    suffix = target.suffix.lower()

    if suffix in {".zip", ".whl", ".jar", ".apk"}:
        try:
            count = 0
            with zipfile.ZipFile(target, "r") as zf:
                for member in zf.infolist():
                    if cancel_event is not None and cancel_event.is_set():
                        return {"status": "cancelled", "summary": "Cancelled by user."}
                    if member.is_dir():
                        continue
                    dest_path = (out_resolved / member.filename).resolve()
                    if not dest_path.is_relative_to(out_resolved):
                        continue
                    dest_path.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(member, "r") as src_f, dest_path.open("wb") as dst_f:
                        shutil.copyfileobj(src_f, dst_f)
                    count += 1
            return {
                "status": "ok",
                "extractor": "zipfile",
                "extract_dir": str(out_resolved),
                "extracted_files": count,
            }
        except (zipfile.BadZipFile, OSError) as exc:
            return {"status": "error", "summary": f"ZIP extraction failed: {exc}"}

    seven_z = _find_7z_executable()
    if seven_z is not None:
        rc, _stdout, stderr, err_kind = _run_subprocess_cancellable(
            [str(seven_z), "x", "-y", f"-o{out_resolved}", str(target)],
            timeout=300,
            cancel_event=cancel_event,
        )
        if err_kind == "cancelled":
            return {"status": "cancelled", "summary": "Cancelled by user."}
        if err_kind in {"timeout", "error"} or rc not in {0, 1}:
            return {
                "status": "error",
                "summary": stderr.strip() or f"7z exited with code {rc}.",
            }
        extracted_count = sum(1 for p in out_resolved.rglob("*") if p.is_file())
        return {
            "status": "ok",
            "extractor": str(seven_z.name),
            "extract_dir": str(out_resolved),
            "extracted_files": extracted_count,
        }

    if suffix == ".exe":
        inno = shutil.which("innoextract")
        if inno:
            rc, _stdout, stderr, err_kind = _run_subprocess_cancellable(
                [inno, "-e", "-d", str(out_resolved), str(target)],
                timeout=300,
                cancel_event=cancel_event,
            )
            if err_kind == "cancelled":
                return {"status": "cancelled", "summary": "Cancelled by user."}
            if rc == 0:
                extracted_count = sum(1 for p in out_resolved.rglob("*") if p.is_file())
                return {
                    "status": "ok",
                    "extractor": "innoextract",
                    "extract_dir": str(out_resolved),
                    "extracted_files": extracted_count,
                }
            return {"status": "error", "summary": stderr.strip() or "innoextract failed."}

    return {
        "status": "not_configured",
        "summary": "7-Zip (7z.exe) or innoextract not found. Install 7-Zip to extract installers/archives safely.",
    }


def load_recent_history(path: Path | None = None) -> list[dict[str, Any]]:
    target = path or RECENT_HISTORY_PATH
    try:
        if target.is_file():
            data = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return data[:10]
    except Exception:
        pass
    return []


def record_recent_history(
    report: dict[str, Any],
    ai_summary: str = "",
    path: Path | None = None,
) -> list[dict[str, Any]]:
    target = path or RECENT_HISTORY_PATH
    overall = compute_overall_triage_summary(report) if "items" not in report and report.get("kind") != "local_pc_audit" else {}
    entry = {
        "timestamp": str(
            report.get("analyzed_at") or time.strftime("%Y-%m-%d %H:%M:%S")
        ),
        "file": report.get("file") or report.get("root") or report.get("kind") or "",
        "hash_algorithm": (
            "SHA-256 + SHA-512"
            if report.get("sha512")
            else report.get("hash_algorithm", "SHA-256" if report.get("sha256") else "")
        ),
        "sha256": report.get("sha256", ""),
        "sha512": report.get("sha512", ""),
        "severity": overall.get("severity", ""),
        "result": report.get("flags") or report.get("baseline_diff") or report.get("kind", ""),
        "report": report,
        "ai_summary": ai_summary,
    }
    history = load_recent_history(target)
    history = [item for item in history if not (item.get("file") == entry["file"] and item.get("sha256") == entry["sha256"])]
    history.insert(0, entry)
    history = history[:10]
    write_atomic_bytes(target, json.dumps(history, ensure_ascii=False, indent=2).encode("utf-8"))
    return history


def _finding_diff_key(item: dict[str, Any]) -> tuple[str, int, str]:
    return (
        str(item.get("category") or ""),
        int(item.get("line") or 0),
        str(item.get("detail") or ""),
    )


def find_previous_report_for_file(
    file_path: str,
    history: list[dict[str, Any]] | None = None,
    *,
    exclude_analyzed_at: str = "",
) -> dict[str, Any] | None:
    """Find the most recent historical report for the same file path."""
    if not file_path:
        return None
    norm_target = os.path.normcase(os.path.normpath(file_path))
    entries = history if history is not None else load_recent_history()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        entry_file = str(entry.get("file") or "")
        if not entry_file:
            continue
        if os.path.normcase(os.path.normpath(entry_file)) != norm_target:
            continue
        prev = entry.get("report")
        if not isinstance(prev, dict):
            continue
        if exclude_analyzed_at and str(prev.get("analyzed_at") or "") == exclude_analyzed_at:
            continue
        return prev
    return None


def compute_report_diff(
    current_report: dict[str, Any],
    previous_report: dict[str, Any],
) -> dict[str, Any]:
    """Compute a concise diff between current and previous static triage reports."""
    prev_overall = compute_overall_triage_summary(previous_report)
    curr_overall = compute_overall_triage_summary(current_report)
    prev_sha = str(previous_report.get("sha256") or "")
    curr_sha = str(current_report.get("sha256") or "")
    sha_changed = bool(prev_sha and curr_sha and prev_sha.lower() != curr_sha.lower())

    prev_risk = prev_overall.get("risk_score")
    curr_risk = curr_overall.get("risk_score")
    risk_delta = (curr_risk - prev_risk) if isinstance(prev_risk, int) and isinstance(curr_risk, int) else None
    yara_delta = int(curr_overall.get("yara_matches") or 0) - int(prev_overall.get("yara_matches") or 0)
    capa_delta = int(curr_overall.get("capa_rules") or 0) - int(prev_overall.get("capa_rules") or 0)

    def _diff_findings(section_key: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        prev_items = (previous_report.get(section_key) or {}).get("findings") or []
        curr_items = (current_report.get(section_key) or {}).get("findings") or []
        prev_map = {_finding_diff_key(x): x for x in prev_items if isinstance(x, dict)}
        curr_map = {_finding_diff_key(x): x for x in curr_items if isinstance(x, dict)}
        added = [curr_map[k] for k in curr_map if k not in prev_map]
        removed = [prev_map[k] for k in prev_map if k not in curr_map]
        return added, removed

    src_added, src_removed = _diff_findings("source_inspection")
    bat_added, bat_removed = _diff_findings("batch_inspection")
    prev_sev = str(prev_overall.get("severity") or "")
    curr_sev = str(curr_overall.get("severity") or "")
    sev_changed = bool(prev_sev and curr_sev and prev_sev != curr_sev)
    has_changes = bool(
        sha_changed
        or sev_changed
        or (risk_delta not in (None, 0))
        or yara_delta != 0
        or capa_delta != 0
        or src_added
        or src_removed
        or bat_added
        or bat_removed
    )
    return {
        "previous_analyzed_at": str(previous_report.get("analyzed_at") or ""),
        "previous_sha256": prev_sha,
        "current_sha256": curr_sha,
        "sha256_changed": sha_changed,
        "previous_severity": prev_sev,
        "current_severity": curr_sev,
        "severity_changed": sev_changed,
        "risk_score_delta": risk_delta,
        "yara_delta": yara_delta,
        "capa_delta": capa_delta,
        "source_added": src_added[:10],
        "source_removed": src_removed[:10],
        "batch_added": bat_added[:10],
        "batch_removed": bat_removed[:10],
        "has_changes": has_changes,
    }


def format_report_diff(diff: object, lang: str = "ko") -> str:
    """Format a computed report diff block for guidance and Markdown exports."""
    if not isinstance(diff, dict):
        return ""
    prev_at = str(diff.get("previous_analyzed_at") or "이전 기록")
    if lang == "ko":
        lines = [f"=== [이전 분석과 비교 (Diff) — 기준: {prev_at}] ==="]
        if diff.get("sha256_changed"):
            lines.append("• SHA-256: 변경됨 (파일 내용이 수정됨)")
        elif diff.get("previous_sha256"):
            lines.append("• SHA-256: 동일 (변경 없음)")
        if diff.get("severity_changed"):
            lines.append(f"• 위험 등급: {diff.get('previous_severity')} → {diff.get('current_severity')}")
        deltas: list[str] = []
        if diff.get("risk_score_delta") not in (None, 0):
            deltas.append(f"위험점수 {diff['risk_score_delta']:+d}")
        if diff.get("capa_delta"):
            deltas.append(f"CAPA {diff['capa_delta']:+d}건")
        if diff.get("yara_delta"):
            deltas.append(f"YARA {diff['yara_delta']:+d}건")
        if deltas:
            lines.append("• 지표 변화: " + ", ".join(deltas))
        for label, key in (
            ("신규 Python 항목", "source_added"),
            ("해소된 Python 항목", "source_removed"),
            ("신규 배치 항목", "batch_added"),
            ("해소된 배치 항목", "batch_removed"),
        ):
            items = diff.get(key) or []
            if items:
                preview = ", ".join(
                    f"{it.get('line', '-')}행 {it.get('category', '-')}" for it in items[:5]
                )
                lines.append(f"• {label} ({len(items)}건): {preview}")
        if not diff.get("has_changes"):
            lines.append("• 이전 분석 대비 변경된 지표나 탐지 항목이 없습니다.")
        return "\n".join(lines)

    lines = [f"=== [Diff vs Previous Analysis — baseline: {prev_at}] ==="]
    if diff.get("sha256_changed"):
        lines.append("• SHA-256: CHANGED (file content modified)")
    elif diff.get("previous_sha256"):
        lines.append("• SHA-256: unchanged")
    if diff.get("severity_changed"):
        lines.append(f"• Severity: {diff.get('previous_severity')} → {diff.get('current_severity')}")
    deltas = []
    if diff.get("risk_score_delta") not in (None, 0):
        deltas.append(f"risk {diff['risk_score_delta']:+d}")
    if diff.get("capa_delta"):
        deltas.append(f"CAPA {diff['capa_delta']:+d}")
    if diff.get("yara_delta"):
        deltas.append(f"YARA {diff['yara_delta']:+d}")
    if deltas:
        lines.append("• Metric deltas: " + ", ".join(deltas))
    for label, key in (
        ("New Python findings", "source_added"),
        ("Resolved Python findings", "source_removed"),
        ("New batch findings", "batch_added"),
        ("Resolved batch findings", "batch_removed"),
    ):
        items = diff.get(key) or []
        if items:
            preview = ", ".join(
                f"line {it.get('line', '-')} {it.get('category', '-')}" for it in items[:5]
            )
            lines.append(f"• {label} ({len(items)}): {preview}")
    if not diff.get("has_changes"):
        lines.append("• No changes compared to the previous analysis.")
    return "\n".join(lines)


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


_CLEAN_URL_RE = re.compile(r"^https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+$")
_CLEAN_IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_CLEAN_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def _filter_interesting_string(category: str, raw_text: str) -> str | None:
    """Filter out obvious XML/version/Delphi-generic extraction noise from IOC categories."""
    val = raw_text.strip()
    if not val:
        return None
    if category == "url":
        if any(ch in val for ch in ("<", ">", '"', "'")) or any(ch.isspace() for ch in val):
            return None
        if val.lower().startswith(("http://", "https://")) and not _CLEAN_URL_RE.match(val):
            return None
        return val
    if category == "ip":
        low = val.lower()
        if "version" in low or "=" in val or '"' in val or not _CLEAN_IP_RE.match(val):
            return None
        octets = val.split(".")
        if any(int(o) > 255 for o in octets):
            return None
        if val in {"0.0.0.0", "1.0.0.0"}:
            return None
        return val
    if category == "email":
        if "`" in val or any(ch in val for ch in ("<", ">", "(", ")", "[", "]")):
            return None
        if not _CLEAN_EMAIL_RE.match(val):
            return None
        return val
    return val


def analyze_file(
    target: Path,
    min_str_len: int = 5,
    *,
    cancel_event: threading.Event | None = None,
    hash_result: tuple[str, int, int] | None = None,
    hash_results: tuple[str, str, int, int] | None = None,
    max_analysis_bytes: int | None = None,
) -> dict[str, Any]:
    analysis_limit = _static_analysis_limit(max_analysis_bytes)
    if hash_results is not None:
        file_sha256, file_sha512, file_size, mtime_ns = hash_results
    elif hash_result is None:
        file_hashes, file_size, mtime_ns = _hash_file_digests(target, cancel_event)
        file_sha256 = file_hashes["SHA-256"]
        file_sha512 = file_hashes["SHA-512"]
    else:
        file_sha256, file_size, mtime_ns = hash_result
        file_sha512, sha512_size, sha512_mtime_ns = _hash_file(
            target, cancel_event, algorithm="SHA-512"
        )
        if (file_size, mtime_ns) != (sha512_size, sha512_mtime_ns):
            raise OSError(f"File changed while it was being hashed: {target}")
    if file_size > analysis_limit:
        raise AnalysisLimitError(
            f"File exceeds the {_static_analysis_limit_text(analysis_limit)} Decepticon analysis limit."
        )

    def check_cancelled() -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError("Static analysis cancelled.")

    check_cancelled()
    mods = _load_reversing_modules()
    binary_mod = mods["binary"]
    packer_mod = mods["packer"]
    strings_mod = mods["strings"]
    symbols_mod = mods["symbols"]

    info = binary_mod.identify_binary(str(target))
    check_cancelled()
    packer = packer_mod.detect_packer(str(target))
    check_cancelled()
    extracted = strings_mod.extract_strings(str(target), min_length=min_str_len)
    check_cancelled()
    grouped = strings_mod.group_by_category(extracted)
    sym_report = symbols_mod.summarize_symbols([s.text for s in extracted])

    interesting_strings: dict[str, list[str]] = {}
    for cat in ("url", "ip", "email", "secret", "crypto", "path", "version", "import"):
        seen: list[str] = []
        for s in grouped.get(cat, []):
            cleaned = _filter_interesting_string(cat, s.text)
            if cleaned and cleaned not in seen:
                seen.append(cleaned)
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
        "size_bytes": file_size,
        "mtime_ns": mtime_ns,
        "hash_algorithm": "SHA-256",
        "hash_algorithms": ["SHA-256", "SHA-512"],
        "sha256": file_sha256,
        "sha512": file_sha512,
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
            result["script_preview"] = raw
        except OSError:
            pass

    return result


def _run_rea_cmd(
    subcmd: str,
    target: Path,
    timeout: int = 20,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any] | None:
    node_exe = shutil.which("node")
    if not node_exe or not REA_ENTRY.is_file():
        return None
    returncode, stdout, stderr, err_kind = _run_subprocess_cancellable(
        [node_exe, str(REA_ENTRY), subcmd, str(target), "--json"],
        timeout=timeout,
        cancel_event=cancel_event,
    )
    if err_kind == "cancelled":
        return {"cancelled": True, "error": "Cancelled by user."}
    if err_kind in {"timeout", "error"} or returncode is None:
        return {"error": stderr.strip() or err_kind}
    if returncode != 0 or not stdout.strip():
        return {"error": stderr.strip() or f"exit={returncode}"}
    try:
        data = json.loads(stdout)
        return data.get("normalized_result", data)
    except json.JSONDecodeError as exc:
        return {"error": str(exc)}


def run_rea_inspection(
    target: Path,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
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
            if cancel_event is not None and cancel_event.is_set():
                out["cancelled"] = True
                out["reason"] = "Cancelled by user."
                break
            res = _run_rea_cmd(cmd, target, cancel_event=cancel_event)
            if res is not None:
                out["checks"][cmd] = res
                if res.get("cancelled"):
                    out["cancelled"] = True
                    out["reason"] = "Cancelled by user."
                    break
    elif ext in {".js", ".mjs", ".cjs", ".asar"}:
        res = _run_rea_cmd("analyze-javascript-application", target, cancel_event=cancel_event)
        if res is not None:
            out["checks"]["analyze-javascript-application"] = res
            if res.get("cancelled"):
                out["cancelled"] = True
                out["reason"] = "Cancelled by user."
    else:
        res = _run_rea_cmd("inspect-byte-entropy", target, cancel_event=cancel_event)
        if res is not None:
            out["checks"]["inspect-byte-entropy"] = res
            if res.get("cancelled"):
                out["cancelled"] = True
                out["reason"] = "Cancelled by user."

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

TEST_PATH_PARTS = {
    "test",
    "tests",
    "validation",
    "spec",
    "specs",
    "__tests__",
}


def _is_test_rel_path(rel_path: str) -> bool:
    p = Path(rel_path.replace("\\", "/"))
    dir_parts = {part.lower() for part in p.parts[:-1]}
    if dir_parts & TEST_PATH_PARTS:
        return True
    name = p.name.lower()
    return (
        name.startswith("test_")
        or name.endswith("_test.py")
        or name.endswith("_spec.py")
        or ".test." in name
        or ".spec." in name
    )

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

MODEL_META_JSON_NAMES = {
    "tokenizer.json",
    "vocabulary.json",
    "vocab.json",
    "config.json",
    "preprocessor_config.json",
    "generation_config.json",
    "tokenizer_config.json",
    "special_tokens_map.json",
    "model.safetensors.index.json",
    "pytorch_model.bin.index.json",
}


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
    max_files: int | None = 1500,
    *,
    respect_gitignore: bool = False,
    source_only: bool = False,
    trusted_hashes_path: Path | None = None,
    cancel_event: threading.Event | None = None,
    max_analysis_bytes: int | None = None,
) -> dict[str, Any]:
    """Scan a distribution folder for pre-release security/exposure posture."""
    analysis_limit = _static_analysis_limit(max_analysis_bytes)
    rows: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    truncated = False
    skipped_runtime = 0
    gi_patterns = _load_gitignore_patterns(root_dir) if respect_gitignore else []
    trusted_hashes = load_trusted_hashes(trusted_hashes_path)

    for path in sorted(root_dir.rglob("*")):
        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError("Folder audit cancelled.")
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
        if max_files is not None and len(rows) >= max_files:
            truncated = True
            break

        try:
            rep = analyze_file(path, cancel_event=cancel_event, max_analysis_bytes=analysis_limit)
        except InterruptedError:
            raise
        except AnalysisLimitError as exc:
            err_entry: dict[str, Any] = {"path": rel_posix, "error": str(exc)}
            try:
                err_entry["size_bytes"] = path.stat().st_size
                digests, _sz, _mt = _hash_file_digests(path, cancel_event)
                err_entry["sha256"] = digests["SHA-256"]
            except InterruptedError:
                raise
            except OSError:
                pass
            errors.append(err_entry)
            continue
        except OSError as exc:
            errors.append({"path": rel_posix, "error": str(exc)})
            continue

        ent = rep["packer"].get("entropy", 0.0)
        risk = rep["symbols"].get("risk_score", 0)
        interesting = rep.get("interesting_strings", {})
        secret_cnt = len(interesting.get("secret", [])) + len(interesting.get("crypto", []))
        net_cnt = len(interesting.get("url", [])) + len(interesting.get("ip", []))
        hint_cnt = len(rep.get("security_hints", []))
        is_model_meta = (
            ext == ".json"
            and path.name.lower() in MODEL_META_JSON_NAMES
            and secret_cnt == 0
            and risk == 0
        )

        flags: list[str] = []
        info_flags: list[str] = []
        if ext == ".vbs":
            flags.append("VBS_백신오탐주의")
        py_size = path.stat().st_size
        if ext == ".py" and py_size > 64 * 1024:
            flags.append("평문_PY_대용량")
        elif ext == ".py" and py_size > 2048:
            info_flags.append("참고_평문_PY")
        if is_model_meta:
            info_flags.append("참고_모델_메타")
        if ext in {".bin", ".serial"} and ent < 5.0:
            flags.append("저엔트로피_데이터(평문의심)")
        if secret_cnt > 0:
            flags.append(f"시크릿/키노출({secret_cnt})")
        if hint_cnt > 0 and not is_model_meta:
            flags.append(f"보안키워드({hint_cnt})")
        if net_cnt > 0 and not is_model_meta:
            flags.append(f"URL/IP노출({net_cnt})")
        if risk > 0:
            flags.append(f"위험API({risk})")

        rel = str(path.relative_to(root_dir))
        rel_parts_lower = {part.lower() for part in Path(rel).parts[:-1]}
        is_runtime = bool(rel_parts_lower & RUNTIME_PATH_PARTS)
        is_test = _is_test_rel_path(rel)
        is_binary = ext in BINARY_EXTENSIONS
        is_trusted = str(rep.get("sha256", "")).lower() in trusted_hashes
        if is_trusted:
            final_flags = ["신뢰 예외"]
        elif flags:
            final_flags = flags
        elif info_flags:
            final_flags = info_flags
        else:
            final_flags = ["양호"]
        rows.append(
            {
                "rel_path": rel,
                "full_path": str(path),
                "ext": ext,
                "is_runtime": is_runtime,
                "is_test": is_test,
                "is_binary": is_binary,
                "size_bytes": rep["size_bytes"],
                "mtime_ns": rep["mtime_ns"],
                "hash_algorithm": "SHA-256",
                "hash_algorithms": ["SHA-256", "SHA-512"],
                "sha256": rep["sha256"],
                "sha512": rep["sha512"],
                "entropy": ent,
                "risk_score": risk,
                "secret_count": secret_cnt,
                "security_hint_count": hint_cnt,
                "net_count": net_cnt,
                "flags": final_flags,
            }
        )

    _non_flagged = (["양호"], ["신뢰 예외"], ["참고_평문_PY"], ["참고_모델_메타"])
    app_items = [r for r in rows if not r["is_runtime"]]
    prod_app_items = [r for r in app_items if not r.get("is_test")]
    test_items = [r for r in app_items if r.get("is_test")]
    runtime_items = [r for r in rows if r["is_runtime"]]
    source_items = [r for r in prod_app_items if not r["is_binary"]]
    binary_items = [r for r in prod_app_items if r["is_binary"]]
    flagged = [r for r in rows if r["flags"] not in _non_flagged]
    app_flagged = [r for r in prod_app_items if r["flags"] not in _non_flagged]
    test_flagged = [r for r in test_items if r["flags"] not in _non_flagged]
    app_info = [
        r for r in prod_app_items
        if r["flags"] in (["참고_평문_PY"], ["참고_모델_메타"], ["참고_평문_PY", "참고_모델_메타"])
    ]

    top_names = {
        p.name.lower()
        for p in root_dir.iterdir()
        if p.is_file()
    } if root_dir.is_dir() else set()
    has_license = any(
        n.startswith(("license", "copying", "third_party_notices"))
        for n in top_names
    )
    has_dependency_manifest = any(
        n in {"requirements.txt", "requirements-dev.txt", "pyproject.toml", "setup.py", "package.json", "cargo.toml", "go.mod", "environment.yml"}
        or (n.startswith("requirements") and n.endswith(".txt"))
        for n in top_names
    )

    return {
        "hash_algorithm": "SHA-256",
        "hash_algorithms": ["SHA-256", "SHA-512"],
        "root": str(root_dir),
        "respect_gitignore": respect_gitignore,
        "source_only": source_only,
        "incomplete": bool(errors or truncated),
        "truncated": truncated,
        "errors": errors,
        "scanned_count": len(rows),
        "flagged_count": len(flagged),
        "app_scanned_count": len(prod_app_items),
        "app_flagged_count": len(app_flagged),
        "app_info_count": len(app_info),
        "test_scanned_count": len(test_items),
        "test_flagged_count": len(test_flagged),
        "source_scanned_count": len(source_items),
        "binary_scanned_count": len(binary_items),
        "runtime_scanned_count": len(runtime_items),
        "skipped_runtime_files": skipped_runtime,
        "release_checks": {
            "has_license": has_license,
            "has_dependency_manifest": has_dependency_manifest,
        },
        "app_items": app_items,
        "items": rows,
    }


def diff_folder_audit(current_audit: dict[str, Any], baseline_json_path: Path) -> dict[str, Any]:
    """Compare current folder audit against a previously saved JSON report."""
    raw = json.loads(baseline_json_path.read_text(encoding="utf-8"))
    base_report = raw.get("report", raw) if isinstance(raw, dict) else {}
    if current_audit.get("incomplete") or base_report.get("incomplete"):
        raise ValueError("Cannot compare incomplete folder audits.")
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


def _hash_file(
    path: Path,
    cancel_event: threading.Event | None = None,
    *,
    algorithm: str = "SHA-256",
) -> tuple[str, int, int]:
    if algorithm not in HASH_ALGORITHMS:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")
    hashes, size_bytes, mtime_ns = _hash_file_digests(
        path, cancel_event, algorithms=(algorithm,)
    )
    return hashes[algorithm], size_bytes, mtime_ns


def _hash_file_digests(
    path: Path,
    cancel_event: threading.Event | None = None,
    *,
    algorithms: tuple[str, ...] = ("SHA-256", "SHA-512"),
) -> tuple[dict[str, str], int, int]:
    digesters = {}
    for algorithm in algorithms:
        hash_spec = HASH_ALGORITHMS.get(algorithm)
        if hash_spec is None:
            raise ValueError(f"Unsupported hash algorithm: {algorithm}")
        digesters[algorithm] = hashlib.new(hash_spec[0])
    try:
        with path.open("rb") as handle:
            before = os.fstat(handle.fileno())
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise InterruptedError("Hash operation cancelled.")
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                for digest in digesters.values():
                    digest.update(chunk)
            after = os.fstat(handle.fileno())
    except InterruptedError:
        raise
    except OSError as exc:
        raise OSError(f"Could not read file for hashing: {path}: {exc}") from exc
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise OSError(f"File changed while it was being hashed: {path}")
    return (
        {algorithm: digest.hexdigest() for algorithm, digest in digesters.items()},
        after.st_size,
        after.st_mtime_ns,
    )


def _hash_target_files(
    target: Path,
    cancel_event: threading.Event | None = None,
    *,
    filters: dict[str, Any] | None = None,
    cached_files: dict[str, dict[str, Any]] | None = None,
) -> tuple[str, dict[str, dict[str, Any]]]:
    expanded = target.expanduser()

    def _entry(path: Path, rel_path: str) -> dict[str, Any]:
        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError("Hash operation cancelled.")
        cached = (
            cached_files.get(rel_path) if cached_files is not None else None
        )
        reused = reuse_baseline_entry(path, cached)
        if reused is not None:
            return reused
        hashes, size_bytes, mtime_ns = _hash_file_digests(path, cancel_event)
        result = {
            "sha256": hashes["SHA-256"],
            "sha512": hashes["SHA-512"],
            "size_bytes": size_bytes,
            "mtime_ns": mtime_ns,
        }
        if cached_files is not None:
            result["hash_source"] = "computed"
        return result

    def _is_link(path: Path) -> bool:
        is_junction = getattr(path, "is_junction", None)
        return path.is_symlink() or bool(is_junction and is_junction())

    if _is_link(expanded):
        raise ValueError(f"Symbolic links are not supported: {target}")
    resolved = expanded.resolve(strict=True)
    if resolved.is_file():
        return "file", {".": _entry(resolved, ".")}
    if not resolved.is_dir():
        raise ValueError(f"Target is not a regular file or folder: {target}")

    files: dict[str, dict[str, Any]] = {}

    def _raise_walk_error(error: OSError) -> None:
        raise error

    for current, dirnames, filenames in os.walk(
        resolved, topdown=True, followlinks=False, onerror=_raise_walk_error
    ):
        if cancel_event is not None and cancel_event.is_set():
            raise InterruptedError("Hash operation cancelled.")
        current_path = Path(current)
        dirnames.sort(key=str.lower)
        filenames.sort(key=str.lower)
        for dirname in dirnames:
            directory = current_path / dirname
            if _is_link(directory):
                raise ValueError(
                    f"Symbolic links are not supported: {directory}"
                )
        for filename in filenames:
            if cancel_event is not None and cancel_event.is_set():
                raise InterruptedError("Hash operation cancelled.")
            path = current_path / filename
            rel_path = path.relative_to(resolved).as_posix()
            if filters:
                if filters["respect_gitignore"] and _is_gitignored(
                    rel_path, filters["gitignore_patterns"]
                ):
                    continue
                if (
                    filters["source_only"]
                    and path.suffix.lower() not in filters["allowed_extensions"]
                ):
                    continue
            if _is_link(path):
                raise ValueError(f"Symbolic links are not supported: {path}")
            files[rel_path] = _entry(path, rel_path)
    return "folder", files


def create_hash_baseline(
    target: Path,
    cancel_event: threading.Event | None = None,
    *,
    respect_gitignore: bool = False,
    source_only: bool = False,
) -> dict[str, Any]:
    """Create a dual-hash manifest with reproducible folder filters."""
    resolved = target.expanduser().resolve(strict=True)
    filters = None
    if resolved.is_dir():
        filters = {
            "respect_gitignore": respect_gitignore,
            "gitignore_patterns": _load_gitignore_patterns(resolved) if respect_gitignore else [],
            "source_only": source_only,
            "allowed_extensions": (
                sorted(AUDIT_EXTENSIONS - BINARY_EXTENSIONS) if source_only else []
            ),
        }
    target_type, files = _hash_target_files(target, cancel_event, filters=filters)
    return {
        "format": HASH_BASELINE_FORMAT,
        "version": HASH_BASELINE_VERSION,
        "algorithm": "SHA-256",
        "algorithms": ["SHA-256", "SHA-512"],
        "target_type": target_type,
        "filters": filters,
        "root": str(resolved),
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "scanned_count": len(files),
        "files": files,
    }


def load_hash_baseline(baseline_path: Path) -> dict[str, Any]:
    """Load and validate a hash baseline manifest before comparing it."""
    try:
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read hash baseline: {exc}") from exc
    if not isinstance(baseline, dict):
        raise ValueError("Invalid hash baseline: expected a JSON object.")
    if "report" in baseline:
        baseline = baseline["report"]
    if not isinstance(baseline, dict):
        raise ValueError("Invalid hash baseline: report must be a JSON object.")
    version = baseline.get("version")
    if (
        baseline.get("format") != HASH_BASELINE_FORMAT
        or not isinstance(version, int)
        or isinstance(version, bool)
        or version not in HASH_BASELINE_SUPPORTED_VERSIONS
        or baseline.get("algorithm") != "SHA-256"
    ):
        raise ValueError("Unsupported or invalid hash baseline format.")
    if version >= 3 and baseline.get("algorithms") != ["SHA-256", "SHA-512"]:
        raise ValueError("Invalid hash baseline algorithms.")
    if not isinstance(baseline.get("target_type"), str) or baseline["target_type"] not in {
        "file",
        "folder",
    }:
        raise ValueError("Invalid hash baseline target type.")
    if version >= 4:
        filters = baseline.get("filters")
        if baseline["target_type"] == "file":
            if filters is not None:
                raise ValueError("Invalid file baseline filters.")
        elif (
            not isinstance(filters, dict)
            or not isinstance(filters.get("respect_gitignore"), bool)
            or not isinstance(filters.get("source_only"), bool)
            or not isinstance(filters.get("gitignore_patterns"), list)
            or not all(isinstance(item, str) for item in filters["gitignore_patterns"])
            or not isinstance(filters.get("allowed_extensions"), list)
            or not all(
                isinstance(item, str) and item.startswith(".") and item == item.lower()
                for item in filters["allowed_extensions"]
            )
            or (not filters["respect_gitignore"] and bool(filters["gitignore_patterns"]))
            or (not filters["source_only"] and bool(filters["allowed_extensions"]))
        ):
            raise ValueError("Invalid folder baseline filters.")
    files = baseline.get("files")
    if not isinstance(files, dict):
        raise ValueError("Invalid hash baseline: files must be an object.")
    for rel_path, entry in files.items():
        if not isinstance(rel_path, str) or not rel_path:
            raise ValueError("Invalid hash baseline: invalid file path.")
        if (
            PurePosixPath(rel_path).is_absolute()
            or PureWindowsPath(rel_path).is_absolute()
            or ".." in PurePosixPath(rel_path).parts
            or ".." in PureWindowsPath(rel_path).parts
            or not isinstance(entry, dict)
        ):
            raise ValueError(f"Invalid hash baseline entry: {rel_path}")
        sha256 = entry.get("sha256")
        size_bytes = entry.get("size_bytes")
        if (
            not isinstance(sha256, str)
            or len(sha256) != 64
            or any(char not in "0123456789abcdef" for char in sha256.lower())
            or not isinstance(size_bytes, int)
            or isinstance(size_bytes, bool)
            or size_bytes < 0
        ):
            raise ValueError(f"Invalid hash baseline entry: {rel_path}")
        entry["sha256"] = sha256.lower()
        if version >= 3:
            sha512 = entry.get("sha512")
            if (
                not isinstance(sha512, str)
                or len(sha512) != 128
                or any(char not in "0123456789abcdef" for char in sha512.lower())
            ):
                raise ValueError(f"Invalid hash baseline entry: {rel_path}")
            entry["sha512"] = sha512.lower()
        mtime_ns = entry.get("mtime_ns")
        if mtime_ns is not None and (
            not isinstance(mtime_ns, int) or isinstance(mtime_ns, bool)
        ):
            raise ValueError(f"Invalid hash baseline entry: {rel_path}")
        if version >= 2 and mtime_ns is None:
            raise ValueError(f"Invalid hash baseline entry: missing mtime_ns for {rel_path}")
    if baseline["target_type"] == "file" and set(files) != {"."}:
        raise ValueError("Invalid single-file hash baseline.")
    return baseline


def compare_hash_baseline(
    target: Path,
    baseline_path: Path,
    cancel_event: threading.Event | None = None,
    *,
    fast: bool = False,
) -> dict[str, Any]:
    """Compare a file or folder against a saved SHA-256 manifest."""
    baseline = load_hash_baseline(baseline_path)
    if fast:
        validate_fast_target(target, baseline)
    target_type, current_files = _hash_target_files(
        target,
        cancel_event,
        filters=baseline.get("filters"),
        cached_files=baseline["files"] if fast else None,
    )
    if target_type != baseline["target_type"]:
        raise ValueError(
            f"Target type mismatch: baseline is for a "
            f"{baseline['target_type']}, "
            f"but the selected target is a {target_type}."
        )
    current_snapshot = {
        "target_type": target_type,
        "root": str(target.expanduser().resolve()),
        "filters": baseline.get("filters"),
        "files": current_files,
    }
    result = compare_hash_snapshots(
        current_snapshot,
        baseline,
        baseline_file=str(baseline_path.expanduser().resolve()),
    )
    if fast:
        return mark_fast_result(result, current_files)
    return result


def compare_hash_snapshots(
    current_snapshot: dict[str, Any],
    baseline: dict[str, Any],
    *,
    baseline_file: str = "",
) -> dict[str, Any]:
    """Compare SHA-256 snapshots and use SHA-512 when present in the baseline."""
    if current_snapshot.get("target_type") != baseline.get("target_type"):
        raise ValueError("Current and baseline snapshot target types do not match.")
    baseline_files = baseline["files"]
    current_files = current_snapshot["files"]
    added = sorted(current_files.keys() - baseline_files.keys())
    removed = sorted(baseline_files.keys() - current_files.keys())
    added_details = [
        {"rel_path": rel_path, **current_files[rel_path]} for rel_path in added
    ]
    removed_details = [
        {"rel_path": rel_path, **baseline_files[rel_path]} for rel_path in removed
    ]

    def _content_changed(rel_path: str) -> bool:
        baseline_entry = baseline_files[rel_path]
        current_entry = current_files[rel_path]
        return (
            current_entry["sha256"] != baseline_entry["sha256"]
            or (
                baseline_entry.get("sha512") is not None
                and current_entry.get("sha512") != baseline_entry["sha512"]
            )
        )

    modified = [
        {
            "rel_path": rel_path,
            "baseline_sha256": baseline_files[rel_path]["sha256"],
            "current_sha256": current_files[rel_path]["sha256"],
            "baseline_sha512": baseline_files[rel_path].get("sha512"),
            "current_sha512": current_files[rel_path].get("sha512"),
            "baseline_size_bytes": baseline_files[rel_path]["size_bytes"],
            "current_size_bytes": current_files[rel_path]["size_bytes"],
            "baseline_mtime_ns": baseline_files[rel_path].get("mtime_ns"),
            "current_mtime_ns": current_files[rel_path].get("mtime_ns"),
            "change_type": "content" if _content_changed(rel_path) else "metadata",
        }
        for rel_path in sorted(current_files.keys() & baseline_files.keys())
        if (
            _content_changed(rel_path)
            or current_files[rel_path]["size_bytes"] != baseline_files[rel_path]["size_bytes"]
            or (
                baseline_files[rel_path].get("mtime_ns") is not None
                and current_files[rel_path].get("mtime_ns")
                != baseline_files[rel_path].get("mtime_ns")
            )
        )
    ]
    unchanged_files = sorted(
        (current_files.keys() & baseline_files.keys())
        - {item["rel_path"] for item in modified}
    )
    algorithms = (
        ["SHA-256", "SHA-512"]
        if "SHA-512" in baseline.get("algorithms", [])
        or any(entry.get("sha512") for entry in baseline_files.values())
        else ["SHA-256"]
    )
    return {
        "kind": "file_integrity_comparison",
        "algorithm": " + ".join(algorithms),
        "algorithms": algorithms,
        "filters": baseline.get("filters"),
        "scope": baseline.get("scope"),
        "root": current_snapshot.get("root", ""),
        "baseline_file": baseline_file or baseline.get("root") or "historical snapshot",
        "scanned_count": len(current_files),
        "unchanged_count": len(unchanged_files),
        "unchanged_files": unchanged_files,
        "files": current_files,
        "added": added,
        "added_details": added_details,
        "modified": modified,
        "removed": removed,
        "removed_details": removed_details,
    }


def verify_external_hash(
    target: Path,
    expected_hash: str,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Verify one file against an externally supplied SHA-256 or SHA-512 value."""
    algorithm, expected = normalize_hash(expected_hash)
    if target.expanduser().is_symlink():
        raise ValueError(f"Symbolic links are not supported: {target}")
    resolved = target.expanduser().resolve(strict=True)
    if not resolved.is_file():
        raise ValueError("A supplied checksum can only be checked against one file.")
    hashes, size_bytes, mtime_ns = _hash_file_digests(resolved, cancel_event)
    current = hashes[algorithm]
    return {
        "kind": "file_integrity_external_hash",
        "algorithm": algorithm,
        "algorithms": ["SHA-256", "SHA-512"],
        "root": str(resolved),
        "expected_hash": expected,
        "current_hash": current,
        "sha256": hashes["SHA-256"],
        "sha512": hashes["SHA-512"],
        "size_bytes": size_bytes,
        "mtime_ns": mtime_ns,
        "matches": current == expected,
        "scanned_count": 1,
    }


def verify_sha256_file(
    target: Path,
    expected_sha256: str,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Backward-compatible SHA-256-only wrapper for external hash verification."""
    algorithm, _ = normalize_hash(expected_sha256)
    if algorithm != "SHA-256":
        raise ValueError("Expected a 64-character SHA-256 value.")
    return verify_external_hash(target, expected_sha256, cancel_event)


def normalize_hash(value: str) -> tuple[str, str]:
    """Detect SHA-256 or SHA-512 from a raw value or common checksum line."""
    matches = re.findall(
        r"(?i)(?<![0-9a-f])(?:[0-9a-f]{128}|[0-9a-f]{64})(?![0-9a-f])",
        value.strip(),
    )
    if len(matches) != 1:
        raise ValueError("Enter exactly one 64-character SHA-256 or 128-character SHA-512 hash.")
    digest = matches[0].lower()
    algorithm = "SHA-256" if len(digest) == 64 else "SHA-512"
    return algorithm, digest


def normalize_sha256(value: str) -> str:
    """Accept only a SHA-256 value or common checksum-line format."""
    algorithm, digest = normalize_hash(value)
    if algorithm != "SHA-256":
        raise ValueError("Expected a 64-character SHA-256 hash.")
    return digest


def load_hash_check_history(
    path: Path | None = None,
) -> list[dict[str, Any]]:
    """Load prior hash checks used for review and rechecking."""
    target = path or HASH_CHECK_HISTORY_PATH
    if not target.is_file():
        return []
    try:
        history = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read hash check history: {exc}") from exc
    if not isinstance(history, list) or any(not isinstance(item, dict) for item in history):
        raise ValueError("Invalid hash check history format.")
    return history[-HASH_CHECK_HISTORY_LIMIT:]


def record_hash_check(
    entry: dict[str, Any],
    path: Path | None = None,
    *,
    cancel_event: threading.Event | None = None,
) -> list[dict[str, Any]]:
    """Append a hash baseline/check result to the bounded local history log."""
    target = path or HASH_CHECK_HISTORY_PATH
    return append_history(
        entry,
        target,
        load_hash_check_history,
        write_atomic_bytes,
        HASH_CHECK_HISTORY_LIMIT,
        cancel_event,
    )


def build_file_hash_history_entry(
    report: dict[str, Any],
    operation: str,
    result: dict[str, Any],
) -> dict[str, Any] | None:
    """Build a recheckable file-history entry only when a valid SHA-256 exists."""
    digest = report.get("sha256")
    if not isinstance(digest, str):
        return None
    try:
        algorithm, digest = normalize_hash(digest)
    except ValueError:
        return None
    if algorithm != "SHA-256":
        return None

    hashes = {"sha256": digest}
    algorithms = ["SHA-256"]
    sha512 = report.get("sha512")
    if sha512:
        if not isinstance(sha512, str):
            return None
        try:
            sha512_algorithm, sha512 = normalize_hash(sha512)
        except ValueError:
            return None
        if sha512_algorithm != "SHA-512":
            return None
        hashes["sha512"] = sha512
        algorithms.append("SHA-512")

    file_path = Path(str(report.get("file", ""))).resolve()
    return {
        "operation": operation,
        "target_path": str(file_path),
        "algorithm": " + ".join(algorithms),
        "algorithms": algorithms,
        "snapshot": {
            "target_type": "file",
            "root": str(file_path),
            "files": {
                ".": {
                    **hashes,
                    "size_bytes": report.get("size_bytes", 0),
                    "mtime_ns": report.get("mtime_ns"),
                }
            },
        },
        "result": result,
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


def render_markdown_report(
    report: dict[str, Any],
    ai_summary: str = "",
    *,
    lang: str = "ko",
) -> str:
    """Render single-file, folder-audit, or PC-audit report as Markdown."""
    lines: list[str] = ["# Static_Triage-GUI Report\n"]
    if report.get("kind") == "file_integrity_external_hash":
        lines.extend(
            [
                f"- **File**: `{report.get('root')}`",
                f"- **Algorithm**: {report.get('algorithm', 'SHA-256')}",
                f"- **Expected hash**: `{report.get('expected_hash')}`",
                f"- **Current hash**: `{report.get('current_hash')}`",
                f"- **SHA-256**: `{report.get('sha256')}`",
                f"- **SHA-512**: `{report.get('sha512')}`",
                f"- **Result**: {'MATCH' if report.get('matches') else 'MISMATCH'}",
            ]
        )
    elif report.get("kind") == "file_integrity_baseline":
        lines.extend(
            [
                f"- **Root**: `{report.get('root')}`",
                f"- **Algorithms**: {' + '.join(report.get('algorithms', ['SHA-256']))}",
                f"- **Files**: {report.get('scanned_count', 0)}",
                "\n## SHA-256 + SHA-512 Baseline\n",
                "| Path | Size | Modified (mtime_ns) | SHA-256 | SHA-512 |",
                "|---|---:|---:|---|---|",
            ]
        )
        for rel_path, entry in sorted(report.get("files", {}).items()):
            display_path = Path(str(report.get("root", ""))).name if rel_path == "." else rel_path
            lines.append(
                f"| `{display_path}` | {entry.get('size_bytes', 0)} | "
                f"{entry.get('mtime_ns', '')} | `{entry.get('sha256', '')}` | "
                f"`{entry.get('sha512', '')}` |"
            )
        if report.get("filters") is not None:
            filters = report["filters"]
            lines.append(
                "\n- **Folder filters**: "
                f".gitignore={'on' if filters['respect_gitignore'] else 'off'}, "
                f"source/settings only={'on' if filters['source_only'] else 'off'} "
                "(saved baseline rules)"
            )
    elif report.get("kind") == "file_integrity_comparison":
        lines.extend(comparison_markdown(report))
    elif "items" in report:
        lines.append(f"- **Root**: `{report.get('root')}`")
        lines.append(
            f"- **Hash Algorithms**: {' + '.join(report.get('hash_algorithms', ['SHA-256']))}"
        )
        lines.append(
            f"- **Scanned**: {report.get('scanned_count', 0)} "
            f"(Flagged: {report.get('flagged_count', 0)}, App: {report.get('app_scanned_count', 0)})\n"
        )
        lines.append("## Flagged / App Items\n")
        lines.append("| Path | Size (bytes) | Modified (mtime_ns) | SHA-256 | SHA-512 | Risk | Secret | Flags |")
        lines.append("|---|---:|---:|---|---|---:|---:|---|")
        for it in report.get("app_items") or report.get("items", []):
            flags = ", ".join(it.get("flags", []))
            lines.append(
                f"| `{it.get('rel_path')}` | {it.get('size_bytes', 0)} | "
                f"{it.get('mtime_ns', '')} | `{it.get('sha256', '')}` | "
                f"`{it.get('sha512', '')}` | "
                f"{it.get('risk_score', 0)} | {it.get('secret_count', 0)} | {flags} |"
            )
        if report.get("errors"):
            lines.append("\n## Unscanned files\n")
            for error in report["errors"]:
                lines.append(f"- `{error['path']}`: {error['error']}")
    elif report.get("kind") == "local_pc_audit":
        lines.append(f"- **Exposed Ports**: {report.get('exposed_ports_count', 0)}")
        lines.append(
            f"- **Startup Entries**: {len(report.get('startup_registry', [])) + len(report.get('startup_files', []))}"
        )
        downloads = report.get("recent_downloads", [])
        if downloads:
            lines.extend(
                [
                    "\n## Recent Downloads\n",
                    "| Path | Size (bytes) | Modified (mtime_ns) | SHA-256 | SHA-512 | Flags |",
                    "|---|---:|---:|---|---|---|",
                ]
            )
            for item in downloads:
                lines.append(
                    f"| `{item.get('path', item.get('name', ''))}` | {item.get('size_bytes', 0)} | "
                    f"{item.get('mtime_ns', '')} | `{item.get('sha256', '')}` | "
                    f"`{item.get('sha512', '')}` | "
                    f"{', '.join(item.get('flags', []))} |"
                )
    else:
        lines.append(f"- **File**: `{report.get('file')}`")
        lines.append(f"- **Size**: {report.get('size_bytes', 0)} bytes")
        lines.append(f"- **Modified (mtime_ns)**: {report.get('mtime_ns', '')}")
        lines.append(
            f"- **Hash Algorithms**: {' + '.join(report.get('hash_algorithms', ['SHA-256']))}"
        )
        if report.get("analyzed_at"):
            lines.append(f"- **Analyzed at**: {report['analyzed_at']}")
        lines.append(f"- **SHA-256**: `{report.get('sha256')}`")
        if report.get("sha512"):
            lines.append(f"- **SHA-512**: `{report.get('sha512')}`")
        lines.append(f"- **Risk Score**: {report.get('symbols', {}).get('risk_score', 0)}")
        if report.get("pipeline"):
            overall = compute_overall_triage_summary(report)
            lines.append(
                f"- **Analysis Status**: {overall['analysis_status_label']}"
            )
    if report.get("kind") not in {
        "file_integrity_baseline",
        "file_integrity_comparison",
        "file_integrity_external_hash",
    }:
        guidance = build_actionable_guidance(report, lang=lang)
        lines.append("\n## Recommended Next Steps\n")
        lines.append(guidance)
    if isinstance(report.get("previous_diff"), dict):
        lines.append("\n## Diff vs Previous Analysis\n")
        lines.append(format_report_diff(report["previous_diff"], lang="en"))
    if isinstance(report.get("source_inspection"), dict):
        source = report["source_inspection"]
        lines.extend(
            [
                "\n## Python Source Static Inspection\n",
                f"- **Status**: {source.get('status', 'unknown')}",
                "- Source was not imported or executed.",
            ]
        )
        if source.get("error"):
            lines.append(f"- **Error**: {source['error']}")
        dep_md = _format_python_dependencies(source.get("dependencies"), lang="en")
        if dep_md:
            lines.append(f"- **Dependencies**: {dep_md}")
        for finding in source.get("findings") or []:
            sev = str(finding.get("severity") or "").strip()
            benign_tag = " (likely benign)" if finding.get("likely_benign") else ""
            sev_prefix = f"[{sev}] " if sev else ""
            lines.append(
                f"- {sev_prefix}`{finding.get('category', '-')}` "
                f"(line {finding.get('line', '-')})"
                f": {finding.get('detail', '-')}{benign_tag}"
            )
    if isinstance(report.get("batch_inspection"), dict):
        batch = report["batch_inspection"]
        lines.extend(
            [
                "\n## Batch Script Static Inspection\n",
                f"- **Status**: {batch.get('status', 'unknown')}",
                "- Batch script was not executed.",
            ]
        )
        if batch.get("error"):
            lines.append(f"- **Error**: {batch['error']}")
        child_md = _format_child_references(batch.get("child_references"), lang="en", indent="  ")
        if child_md:
            lines.append("- **Child script references (static trace)**:")
            lines.extend(child_md)
        for finding in batch.get("findings") or []:
            sev = str(finding.get("severity") or "").strip()
            sev_prefix = f"[{sev}] " if sev else ""
            lines.append(
                f"- {sev_prefix}`{finding.get('category', '-')}` "
                f"(line {finding.get('line', '-')})"
                f": {finding.get('detail', '-')}"
            )
            lines.extend(
                format_batch_finding_details(finding, lang="en")
            )
    if isinstance(report.get("model_inspection"), dict):
        model = report["model_inspection"]
        lines.extend(
            [
                "\n## AI Model Static Inspection\n",
                f"- **Format**: {model.get('format', 'unknown')}",
                f"- **Risk level**: {model.get('risk_level', 'unknown')}",
                f"- **Safe to load**: {model.get('safe_to_load')}",
            ]
        )
        lines.extend(f"- {item}" for item in model.get("findings") or [])
    if ai_summary:
        lines.append("\n## AI Summary\n")
        lines.append(ai_summary)
    if report.get("tools"):
        lines.append("\n## Extension Tools\n")
        for name, tool_result in report["tools"].items():
            lines.append(f"### {name.upper()}")
            lines.append(f"- **Status**: {tool_result.get('status', 'unknown')}")
            if tool_result.get("version"):
                lines.append(f"- **Version**: {tool_result['version']}")
            if tool_result.get("summary"):
                lines.append(f"- **Summary**: {tool_result['summary']}")
            fence = "```"
            serialized = json.dumps(tool_result, ensure_ascii=False, indent=2)
            if len(serialized.encode("utf-8")) > 64 * 1024:
                serialized = json.dumps(
                    summarize_tool_for_llm(name, tool_result),
                    ensure_ascii=False,
                    indent=2,
                )
            while fence in serialized:
                fence += "`"
            lines.extend((f"{fence}json", serialized, fence, ""))
    pipeline = report.get("pipeline")
    if pipeline:
        lines.append("\n## Analysis Pipeline Progress\n")
        if pipeline.get("analyzed_at") or report.get("analyzed_at"):
            lines.append(
                f"- **Analyzed at**: "
                f"{pipeline.get('analyzed_at') or report.get('analyzed_at')}"
            )
        lines.append(
            f"- **Analysis status**: "
            f"{compute_overall_triage_summary(report)['analysis_status_label']}"
        )
        lines.append(f"- **Total duration**: {pipeline.get('duration_seconds', 0)} seconds")
        lines.append("| Order | Tool | Status | Duration (seconds) |")
        lines.append("|---:|---|---|---:|")
        for index, stage in enumerate(pipeline.get("stages", []), start=1):
            st = str(stage.get("status", ""))
            badge = format_stage_status_badge(st, lang=lang)
            lines.append(
                f"| {index} | {stage.get('name', '')} | {st} ({badge}) "
                f"| {stage.get('duration_seconds', 0)} |"
            )
    return "\n".join(lines) + "\n"


def write_atomic_bytes(target: Path, payload: bytes) -> None:
    """Write bytes to a temporary file, fsync, verify exact bytes, and atomically replace target."""
    resolved = target.resolve()
    if resolved.parent == resolved:
        raise ValueError("Invalid save path.")
    resolved.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix="triage-save-", dir=resolved.parent)
    temporary = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if temporary.read_bytes() != payload:
            raise OSError("Saved file verification failed.")
        os.replace(temporary, resolved)
    finally:
        temporary.unlink(missing_ok=True)


def _html_shell(
    title: str,
    meta: str,
    body_html: str,
    nav_html: str = "",
    *,
    lang: str = "ko",
) -> str:
    esc = html.escape
    escaped_title = esc(title)
    nav_block = f"<nav class='part-nav no-print'>{nav_html}</nav>" if nav_html else ""
    if lang == "ko":
        lbl_dir, lbl_port, lbl_land, lbl_full, lbl_print = (
            "보기/인쇄 방향:", "세로 A4", "가로 A4", "전체 폭", "인쇄 / PDF"
        )
    else:
        lbl_dir, lbl_port, lbl_land, lbl_full, lbl_print = (
            "View / Print Layout:", "Portrait A4", "Landscape A4", "Full Width", "Print / PDF"
        )
    toolbar = (
        "<div class='toolbar no-print'>"
        f"<span>{lbl_dir}</span>"
        f"<button type='button' onclick=\"setLayout('portrait')\">{lbl_port}</button>"
        f"<button type='button' onclick=\"setLayout('landscape')\">{lbl_land}</button>"
        f"<button type='button' onclick=\"setLayout('full')\">{lbl_full}</button>"
        f"<button type='button' onclick='window.print()'>{lbl_print}</button>"
        "</div>"
    )
    extra_css, hl_js = search_css_and_highlight_js()
    style = (
        "<style id='page-rule'>@page{size:A4 portrait;margin:14mm}</style>"
        "<style>"
        "*{box-sizing:border-box}"
        "body{margin:0;padding:18px;background:#eceff3;color:#1f2328;"
        "font-family:'Malgun Gothic',system-ui,sans-serif;font-size:13.5px;line-height:1.55}"
        ".sheet{margin:0 auto;max-width:210mm;background:#fff;padding:16mm;box-shadow:0 2px 14px #0002;border-radius:6px}"
        "body.layout-landscape .sheet{max-width:297mm}"
        "body.layout-full .sheet{max-width:100%}"
        "h1{margin:0 0 8px;font-size:20px;color:#0f172a;overflow-wrap:anywhere}"
        "h2{margin:20px 0 8px;font-size:15px;color:#1d4ed8;border-bottom:1px solid #e2e8f0;padding-bottom:4px}"
        "h3{margin:14px 0 6px;font-size:13.5px;color:#334155}"
        ".meta{color:#475569;font-size:12.5px;margin:0 0 12px;overflow-wrap:anywhere}"
        ".toolbar{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:0 auto 12px;max-width:297mm;"
        "background:#fff;padding:8px 12px;border-radius:6px;box-shadow:0 1px 6px #0001;font-size:12.5px}"
        ".toolbar button{border:1px solid #cbd5e1;background:#f8fafc;color:#0f172a;border-radius:6px;"
        "padding:4px 10px;cursor:pointer;font-size:12px}"
        ".toolbar button:hover{background:#e2e8f0}"
        ".part-nav{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0;font-size:12.5px}"
        ".part-nav a{display:inline-block;padding:4px 10px;border:1px solid #cbd5e1;border-radius:6px;"
        "text-decoration:none;color:#1d4ed8;background:#f8fafc}"
        ".part-nav a:hover{background:#e0f2fe}"
        "table{width:100%;border-collapse:collapse;margin-top:8px;table-layout:fixed}"
        "th,td{border:1px solid #cbd5e1;padding:6px 8px;text-align:left;font-size:12px;vertical-align:top;overflow-wrap:anywhere}"
        "th{background:#f1f5f9;color:#0f172a}"
        "tr.warn{background:#fef2f2}"
        "tr.ok{background:#f8fafc}"
        ".badge{display:inline-block;padding:2px 6px;border-radius:4px;font-size:11px;font-weight:600;background:#e2e8f0;color:#0f172a}"
        ".badge-ok{background:#dcfce7;color:#166534}.badge-warn{background:#fef3c7;color:#92400e}"
        ".badge-err{background:#fee2e2;color:#991b1b}.badge-skip{background:#e2e8f0;color:#475569}"
        "pre{background:#f8fafc;border:1px solid #e2e8f0;padding:10px;border-radius:6px;"
        "white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;font-family:Consolas,monospace;font-size:12px}"
        "code{font-family:Consolas,monospace;overflow-wrap:anywhere}"
        f"{extra_css}"
        "@media print{body{background:#fff;padding:0}.sheet{max-width:none!important;padding:0;box-shadow:none;border-radius:0}.no-print{display:none!important}}"
        "</style>"
    )
    script = (
        "<script>"
        "function setLayout(mode){"
        "document.body.className=mode==='landscape'?'layout-landscape':(mode==='full'?'layout-full':'');"
        "var r=document.getElementById('page-rule');"
        "if(r){r.textContent=mode==='landscape'?'@page{size:A4 landscape;margin:12mm}':'@page{size:A4 portrait;margin:14mm}';}"
        "}"
        "</script>"
        f"{hl_js}"
    )
    html_lang = html.escape(lang or "ko")
    return (
        f"<!doctype html><html lang='{html_lang}'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{escaped_title}</title>{style}</head>"
        f"<body>{toolbar}<main class='sheet'>"
        f"<h1>{escaped_title}</h1><p class='meta'>{esc(meta)}</p>"
        f"{nav_block}{body_html}{nav_block}</main>{script}</body></html>"
    )


def _render_pipeline_html_table(report: dict[str, Any], *, lang: str = "ko") -> str:
    esc = html.escape
    pipeline = report.get("pipeline")
    if not isinstance(pipeline, dict):
        return ""
    rows: list[str] = []
    for index, stage in enumerate(pipeline.get("stages", []), start=1):
        st = str(stage.get("status", "unknown"))
        cat = classify_stage_display_status(st)
        badge_cls = (
            "badge-ok" if cat == "ok"
            else ("badge-skip" if cat == "not_applicable"
                  else ("badge-warn" if cat == "skipped" else "badge-err"))
        )
        badge_text = format_stage_status_badge(st, lang=lang)
        rows.append(
            f"<tr><td>{index}</td><td><b>{esc(str(stage.get('name', '')).upper())}</b></td>"
            f"<td><span class='badge {badge_cls}'>{esc(badge_text)}</span></td>"
            f"<td>{stage.get('duration_seconds', 0.0)}s</td>"
            f"<td>{esc(str(stage.get('summary', '')))}</td></tr>"
        )
    if lang == "ko":
        hdr = f"<h2>분석 파이프라인 실행 경과 (총 {pipeline.get('duration_seconds', 0.0)}초)</h2>"
        cols = ("순서", "도구", "상태", "소요", "요약")
    else:
        hdr = f"<h2>Analysis Pipeline Run Progress (Total {pipeline.get('duration_seconds', 0.0)}s)</h2>"
        cols = ("#", "Tool", "Status", "Duration", "Summary")
    return (
        f"{hdr}"
        f"<table><thead><tr><th style='width:46px'>{cols[0]}</th><th style='width:110px'>{cols[1]}</th>"
        f"<th style='width:110px'>{cols[2]}</th><th style='width:76px'>{cols[3]}</th><th>{cols[4]}</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _render_folder_table_html(items: list[dict[str, Any]]) -> str:
    esc = html.escape
    rows: list[str] = []
    for row_idx, it in enumerate(items, start=1):
        flags = esc(", ".join(it.get("flags", [])))
        cls = "ok" if it.get("flags") == ["양호"] else "warn"
        rows.append(
            f"<tr id='line-{row_idx}' class='{cls}'><td><code>{esc(str(it.get('rel_path')))}</code></td>"
            f"<td>{it.get('size_bytes', 0)}</td><td>{it.get('mtime_ns', '')}</td>"
            f"<td><code>{esc(str(it.get('sha256', '')))}</code></td>"
            f"<td><code>{esc(str(it.get('sha512', '')))}</code></td>"
            f"<td>{it.get('risk_score', 0)}</td><td>{it.get('secret_count', 0)}</td>"
            f"<td>{it.get('entropy', 0.0):.3f}</td><td>{flags}</td></tr>"
        )
    return (
        "<table><thead><tr><th>Path</th><th>Size</th><th>Modified (mtime_ns)</th>"
        "<th>SHA-256</th><th>SHA-512</th><th style='width:56px'>Risk</th>"
        "<th style='width:58px'>Secret</th><th style='width:70px'>Entropy</th>"
        "<th style='width:220px'>Flags</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def render_html_report(
    report: dict[str, Any],
    ai_summary: str = "",
    *,
    lang: str = "ko",
) -> str:
    """Render a self-contained offline HTML triage report (portrait/landscape/full-width)."""
    esc = html.escape
    if report.get("kind") in {
        "file_integrity_baseline",
        "file_integrity_comparison",
        "file_integrity_external_hash",
    }:
        algorithm_label = " + ".join(
            report.get("algorithms", [report.get("algorithm", "SHA-256")])
        )
        title = f"{algorithm_label} File Integrity"
        meta = (
            f"Target: {report.get('root', '-')} | "
            f"Scanned: {report.get('scanned_count', 0)} | "
            f"Algorithms: {algorithm_label}"
        )
        warning = ""
        if report.get("comparison_mode") == "fast":
            warning = (
                "<h2>Fast comparison — not a full integrity verification</h2>"
                f"<p>Hashed: {report.get('hashed_count', 0)}; "
                f"reused without hashing: {report.get('reused_count', 0)}. "
                "Matching size and modification time do not prove "
                "file contents are unchanged.</p>"
            )
        json_text = json.dumps(report, ensure_ascii=False, indent=2)
        body = f"{warning}<pre>{esc(json_text)}</pre>"
        markup = _html_shell(title, meta, body)
        if markup.encode("utf-8").decode("utf-8") != markup:
            raise ValueError("HTML UTF-8 검증에 실패했습니다.")
        return markup
    is_ko = lang == "ko"
    guidance_hdr = (
        "권장 다음 단계 (전문가 지표 + 일반 사용자 안내)"
        if is_ko
        else "Recommended Next Steps (Technical + User Guidance)"
    )
    ai_hdr = "AI 요약" if is_ko else "AI Summary"
    guidance_block = f"<h2>{guidance_hdr}</h2><pre>{esc(build_actionable_guidance(report, lang=lang))}</pre>"
    ai_block = f"<h2>{ai_hdr}</h2><pre>{esc(ai_summary)}</pre>" if ai_summary else ""
    if "items" in report:
        title = f"Folder Audit — {report.get('root', '')}"
        meta = (
            f"Scanned: {report.get('scanned_count', 0)} | "
            f"Flagged: {report.get('flagged_count', 0)} | "
            f"App: {report.get('app_scanned_count', 0)}"
        )
        items = report.get("app_items") or report.get("items", [])
        error_lines = "\n".join(
            f"{item['path']}: {item['error']}" for item in report.get("errors", [])
        )
        err_hdr = "미검사 파일" if is_ko else "Uninspected Files"
        items_hdr = f"점검 항목 ({len(items)}건)" if is_ko else f"Checked Items ({len(items)})"
        error_block = f"<h2>{err_hdr}</h2><pre>{esc(error_lines)}</pre>" if error_lines else ""
        body = f"{guidance_block}{ai_block}{error_block}<h2>{items_hdr}</h2>{_render_folder_table_html(items)}"
    else:
        title = f"Triage Report — {report.get('file') or report.get('kind') or 'Report'}"
        overall = compute_overall_triage_summary(report)
        if is_ko:
            risk_txt = "건너뜀 (-)" if overall["risk_score"] is None else str(overall["risk_score"])
            status_txt = overall["analysis_status_label"]
        else:
            risk_txt = "Skipped (-)" if overall["risk_score"] is None else str(overall["risk_score"])
            status_en = {
                "complete": "Complete",
                "partial": "Partial",
                "not_applicable": "N/A",
                "failed": "Failed",
                "not_inspected": "Not Inspected",
            }
            status_txt = status_en.get(overall.get("analysis_status", "not_inspected"), "Not Inspected")
        analyzed_txt = report.get("analyzed_at") or (report.get("pipeline") or {}).get("analyzed_at") or "-"
        analyzed_lbl = f"검사 일시: {analyzed_txt}" if is_ko else f"Analyzed: {analyzed_txt}"
        meta = (
            f"{analyzed_lbl} | "
            f"SHA-256: {report.get('sha256', '-')} | "
            f"SHA-512: {report.get('sha512', '-')} | "
            f"Size: {report.get('size_bytes', 0)} bytes | "
            f"Modified (mtime_ns): {report.get('mtime_ns', '-')} | "
            f"Status: {status_txt} | "
            f"Decepticon Risk: {risk_txt} | YARA: {overall['yara_matches']} | "
            f"CAPA: {overall['capa_rules']} | FLOSS Obfuscated: {overall['floss_obfuscated']}"
        )
        pipeline_html = _render_pipeline_html_table(report, lang=lang)
        tools_blocks: list[str] = []
        for name, res in (report.get("tools") or {}).items():
            if isinstance(res, dict):
                tools_blocks.append(
                    f"<h3>{esc(name.upper())}</h3>"
                    f"<pre>{esc(format_extension_tool_display(name, res, lang=lang, raw_json_max_bytes=64 * 1024))}</pre>"
                )
        tools_hdr = "도구별 상세 결과" if is_ko else "Tool Details"
        raw_hdr = "상세 JSON" if is_ko else "Raw JSON"
        tools_html = f"<h2>{tools_hdr}</h2>{''.join(tools_blocks)}" if tools_blocks else ""
        raw_report_json = json.dumps(report, ensure_ascii=False, indent=2)
        if len(raw_report_json.encode("utf-8")) > 64 * 1024:
            raw_report_json = json.dumps(
                build_llm_triage_payload(report, unlimited=False),
                ensure_ascii=False,
                indent=2,
            )
        raw_html = f"<h2>{raw_hdr}</h2><pre>{esc(raw_report_json)}</pre>"
        body = f"{guidance_block}{pipeline_html}{ai_block}{tools_html}{raw_html}"

    markup = _html_shell(title, meta, body, lang=lang)
    payload = markup.encode("utf-8")
    if payload.decode("utf-8") != markup:
        raise ValueError("HTML UTF-8 검증에 실패했습니다.")
    return markup


def export_html_bundle(
    target: Path,
    report: dict[str, Any],
    ai_summary: str = "",
    *,
    lang: str = "ko",
    max_bytes: int = HTML_SPLIT_MAX_BYTES,
    max_folder_items: int = HTML_SPLIT_MAX_ITEMS,
    always_split: bool = False,
) -> list[Path]:
    """Export HTML report, automatically splitting large reports into linked part files."""
    esc = html.escape
    single_html = render_html_report(report, ai_summary, lang=lang)
    single_bytes = single_html.encode("utf-8")
    if single_bytes.decode("utf-8") != single_html:
        raise ValueError("HTML UTF-8 검증에 실패했습니다.")

    folder_items = (report.get("app_items") or report.get("items", [])) if "items" in report else []
    needs_split = always_split or len(single_bytes) > max_bytes or len(folder_items) > max_folder_items
    if not needs_split:
        write_atomic_bytes(target, single_bytes)
        return [target]

    parts: list[tuple[str, str, list[tuple[int, str]]]] = []
    if "items" in report:
        title = f"Folder Audit — {report.get('root', '')}"
        meta = (
            f"Scanned: {report.get('scanned_count', 0)} | "
            f"Flagged: {report.get('flagged_count', 0)} | "
            f"App: {report.get('app_scanned_count', 0)} (분할 저장)"
        )
        chunk_size = max(1, max_folder_items)
        for idx in range(0, max(1, len(folder_items)), chunk_size):
            chunk = folder_items[idx : idx + chunk_size]
            part_num = (idx // chunk_size) + 1
            raw_lines = [
                (
                    row_i,
                    json.dumps(it, ensure_ascii=False),
                )
                for row_i, it in enumerate(chunk, start=1)
            ]
            parts.append((
                f"파트 {part_num} ({idx + 1}~{idx + len(chunk)}번 항목)",
                f"<h2>점검 항목 ({idx + 1}~{idx + len(chunk)})</h2>{_render_folder_table_html(chunk)}",
                raw_lines,
            ))
        index_summary = f"<h2>AI 요약</h2><pre>{esc(ai_summary)}</pre>" if ai_summary else ""
    elif report.get("kind") == "file_integrity_comparison":
        title = f"Hash Comparison — {report.get('root', '')}"
        meta = (
            f"Scanned: {report.get('scanned_count', 0)} | "
            f"Modified: {len(report.get('modified', []))} | "
            f"Added: {len(report.get('added', []))} | "
            f"Removed: {len(report.get('removed', []))} (분할 저장)"
        )
        comp_lines = format_comparison(report).splitlines()
        chunk_lines = max(100, max_folder_items)
        for idx in range(0, max(1, len(comp_lines)), chunk_lines):
            chunk_txt = "\n".join(comp_lines[idx : idx + chunk_lines])
            anchored_html, raw_lines = add_line_anchors(chunk_txt)
            part_num = (idx // chunk_lines) + 1
            parts.append((
                f"비교 파트 {part_num} ({idx + 1}~{idx + len(raw_lines)}줄)",
                f"<h2>해시 비교 상세 ({idx + 1}~{idx + len(raw_lines)}줄)</h2><pre>{anchored_html}</pre>",
                raw_lines,
            ))
        index_summary = ""
    else:
        title = f"Triage Report — {report.get('file') or report.get('kind') or 'Report'}"
        overall = compute_overall_triage_summary(report)
        risk_txt = "건너뜀 (-)" if overall["risk_score"] is None else str(overall["risk_score"])
        meta = (
            f"SHA-256: {report.get('sha256', '-')} | Risk: {risk_txt} | "
            f"YARA: {overall['yara_matches']} | CAPA: {overall['capa_rules']} (분할 저장)"
        )
        base_info = {
            k: v for k, v in report.items() if k != "tools"
        }
        base_anchored, base_lines = add_line_anchors(
            json.dumps(base_info, ensure_ascii=False, indent=2)
        )
        parts.append((
            "기본 정적 지표 / REA / 메타 JSON",
            f"<h2>기본 정적 및 REA 상세</h2><pre>{base_anchored}</pre>",
            base_lines,
        ))
        for name, res in (report.get("tools") or {}).items():
            if isinstance(res, dict):
                tool_anchored, tool_lines = add_line_anchors(
                    format_extension_tool_display(
                        name, res, lang=lang, raw_json_max_bytes=64 * 1024
                    )
                )
                parts.append((
                    f"{name.upper()} 상세 결과" if lang == "ko" else f"{name.upper()} Details",
                    f"<h2>{esc(name.upper())} {'상세 결과' if lang == 'ko' else 'Details'}</h2><pre>{tool_anchored}</pre>",
                    tool_lines,
                ))
        pipeline_html = _render_pipeline_html_table(report, lang=lang)
        guidance_hdr = (
            "권장 다음 단계 (전문가 지표 + 일반 사용자 안내)"
            if lang == "ko"
            else "Recommended Next Steps (Technical + User Guidance)"
        )
        ai_hdr = "AI 요약" if lang == "ko" else "AI Summary"
        guidance_block = f"<h2>{guidance_hdr}</h2><pre>{esc(build_actionable_guidance(report, lang=lang))}</pre>"
        ai_block = f"<h2>{ai_hdr}</h2><pre>{esc(ai_summary)}</pre>" if ai_summary else ""
        index_summary = f"{guidance_block}{pipeline_html}{ai_block}"

    written: list[Path] = []
    part_paths = [
        target.with_name(f"{target.stem}_part{idx}{target.suffix or '.html'}")
        for idx in range(1, len(parts) + 1)
    ]

    search_entries: list[dict[str, Any]] = []
    for idx, (_label, _body, raw_lines) in enumerate(parts):
        search_entries.extend(
            extract_part_search_entries(part_paths[idx].name, raw_lines)
        )
    search_section = build_index_search_section(search_entries)

    index_links = "".join(
        f"<a href='{esc(urllib.parse.quote(part_paths[idx].name))}'>"
        f"{idx + 1}. {esc(label)}</a>"
        for idx, (label, _content, _lines) in enumerate(parts)
    )
    index_body = (
        f"{index_summary}{search_section}"
        f"<h2>분할 상세 목차 ({len(parts)}개 파트)</h2>"
        f"<div class='part-nav'>{index_links}</div>"
    )
    index_html = _html_shell(title, meta, index_body)
    index_bytes = index_html.encode("utf-8")
    if index_bytes.decode("utf-8") != index_html:
        raise ValueError("HTML UTF-8 검증에 실패했습니다.")
    write_atomic_bytes(target, index_bytes)
    written.append(target)

    for idx, ((label, part_body, _lines), part_path) in enumerate(zip(parts, part_paths)):
        nav_items = [
            f"<a href='{esc(urllib.parse.quote(target.name))}'>"
            "메인 요약으로</a>"
        ]
        if idx > 0:
            name = urllib.parse.quote(part_paths[idx - 1].name)
            nav_items.append(f"<a href='{esc(name)}'>← 이전 파트</a>")
        if idx + 1 < len(part_paths):
            name = urllib.parse.quote(part_paths[idx + 1].name)
            nav_items.append(f"<a href='{esc(name)}'>다음 파트 →</a>")
        part_html = _html_shell(f"{title} — {label}", meta, part_body, nav_html="".join(nav_items))
        part_bytes = part_html.encode("utf-8")
        if part_bytes.decode("utf-8") != part_html:
            raise ValueError("HTML UTF-8 검증에 실패했습니다.")
        write_atomic_bytes(part_path, part_bytes)
        written.append(part_path)

    return written


LLM_OUTPUT_LANGUAGE_INSTRUCTIONS = {
    "ko": "중요: 설명 문장은 반드시 한국어로 작성하세요. "
    "단, 파일 경로, 해시값(SHA-256 등), 도구명(Decepticon, REA, CAPA, FLOSS, YARA), "
    "함수·API·심볼명 등 고유 기술 식별자는 번역하거나 생략하지 말고 원문 그대로 표기하세요. "
    "내부 추론 과정(thinking/analysis)은 출력하지 말고 최종 보고서만 작성하세요.",
    "en": "CRITICAL: Write all narrative explanations strictly in English. "
    "Preserve original file paths, hashes (e.g., SHA-256), tool names, and symbol identifiers as-is. "
    "Do not output internal reasoning or thinking blocks.",
    "ja": "重要: 回答の説明文は必ず日本語で書いてください。ファイルパス・ハッシュ・ツール名・識別子は原文のまま記載してください。",
    "zh-CN": "重要：说明文字必须使用简体中文，文件路径、哈希值、工具名和代码标识符请保留原文。",
    "zh-TW": "重要：說明文字必須使用繁體中文，檔案路徑、雜湊值、工具名稱與程式碼識別符請保留原文。",
    "es": "CRÍTICO: debes escribir toda la respuesta estrictamente en español. "
    "No uses otro idioma.",
    "fr": "CRITIQUE : écrivez toute la réponse strictement en français. "
    "N'utilisez aucune autre langue.",
    "de": "KRITISCH: Schreiben Sie die gesamte Antwort ausschließlich auf Deutsch. "
    "Verwenden Sie keine andere Sprache.",
    "ru": "КРИТИЧЕСКИ ВАЖНО: весь ответ должен быть написан только на русском языке. "
    "Не используйте другие языки.",
    "ar": "مهم جدًا: يجب كتابة الرد بالكامل باللغة العربية فقط، دون استخدام أي لغة أخرى.",
    "hi": "महत्वपूर्ण: पूरा उत्तर केवल हिंदी में लिखें। किसी अन्य भाषा का उपयोग न करें।",
    "pt": "CRÍTICO: escreva toda a resposta estritamente em português. "
    "Não use nenhum outro idioma.",
    "id": "PENTING: tulis seluruh respons hanya dalam bahasa Indonesia. "
    "Jangan gunakan bahasa lain.",
    "vi": "QUAN TRỌNG: toàn bộ câu trả lời phải viết hoàn toàn bằng tiếng Việt. "
    "Không sử dụng ngôn ngữ khác.",
    "it": "IMPORTANTE: scrivi l'intera risposta rigorosamente in italiano. "
    "Non usare altre lingue.",
    "th": "สำคัญ: เขียนคำอธิบายเป็นภาษาไทย โดยคงเส้นทางไฟล์ แฮช ชื่อเครื่องมือ และตัวระบุทางเทคนิคไว้ตามเดิม",
    "tr": "ÖNEMLİ: Açıklamaları Türkçe yazın. Dosya yolları, hash değerleri, araç adları ve semboller olduğu gibi kalsın.",
    "nl": "BELANGRIJK: Schrijf alle uitleg in het Nederlands. Behoud bestandspaden, hashes, toolnamen en symbolen origineel.",
    "pl": "WAŻNE: Wszystkie opisy pisz po polsku. Zachowaj oryginalne ścieżki plików, hashe, nazwy narzędzi i symbole.",
    "uk": "ВАЖЛИВО: Пишіть пояснення українською мовою. Шляхи до файлів, хеші, назви інструментів і символи залишайте без змін.",
    "sv": "VIKTIGT: Skriv alla förklaringar på svenska. Behåll filsökvägar, hashvärden, verktygsnamn och symboler i original.",
}


def _llm_output_language_instruction(lang: str) -> str:
    return LLM_OUTPUT_LANGUAGE_INSTRUCTIONS.get(
        lang,
        LLM_OUTPUT_LANGUAGE_INSTRUCTIONS["ko"],
    )


def _llm_messages(
    system_prompt: str,
    user_prompt: str,
    lang: str,
) -> list[dict[str, str]]:
    language_instruction = _llm_output_language_instruction(lang)
    return [
        {
            "role": "system",
            "content": f"{system_prompt}\n\n{language_instruction}",
        },
        {
            "role": "user",
            "content": f"{user_prompt}\n\n{language_instruction}",
        },
    ]


_THINK_BLOCK_RE = re.compile(
    r"<(?:think|thought|\|thought\|)>.*?</(?:think|thought|\|thought\|)>",
    re.DOTALL | re.IGNORECASE,
)
_HARMONY_SPECIAL_TOKEN_RE = re.compile(
    r"<\|(?:return|end|start|call|message|channel)\|>",
    re.IGNORECASE,
)
_PENDING_REASONING_PREFIXES = (
    "to=self",
    "<think>",
    "<thought>",
    "<|thought|>",
    "<|channel|>analysis",
    "<|start|>analysis",
)


def strip_llm_reasoning(text: str, *, strip_trailing: bool = True) -> str:
    """Remove model thinking/reasoning blocks (e.g. <think>, Harmony channels, to=self)."""
    if not text:
        return ""
    cleaned = text.lstrip()

    if "<|channel|>final<|message|>" in cleaned:
        cleaned = cleaned.rsplit("<|channel|>final<|message|>", 1)[-1]
        cleaned = _HARMONY_SPECIAL_TOKEN_RE.sub("", cleaned)

    if cleaned.lower().startswith("to=self"):
        marker = "assistant to=user"
        idx = cleaned.lower().rfind(marker)
        if idx != -1:
            cleaned = cleaned[idx + len(marker):]

    cleaned = _THINK_BLOCK_RE.sub("", cleaned)
    cleaned = _HARMONY_SPECIAL_TOKEN_RE.sub("", cleaned)
    return cleaned.strip() if strip_trailing else cleaned.lstrip()


def _extract_streaming_visible_text(raw_text: str) -> str:
    """Return user-visible portion of streaming LLM output while hiding incomplete reasoning."""
    stripped = raw_text.lstrip()
    if not stripped:
        return ""
    lowered = stripped.lower()

    for prefix in _PENDING_REASONING_PREFIXES:
        if len(lowered) < len(prefix) and prefix.startswith(lowered):
            return ""

    if lowered.startswith("to=self"):
        if "assistant to=user" not in lowered:
            return ""
    elif lowered.startswith("<think>") and "</think>" not in lowered:
        return ""
    elif lowered.startswith("<thought>") and "</thought>" not in lowered:
        return ""
    elif lowered.startswith("<|thought|>") and "</|thought|>" not in lowered:
        return ""
    elif (
        lowered.startswith("<|channel|>analysis") or lowered.startswith("<|start|>analysis")
    ) and "<|channel|>final<|message|>" not in lowered:
        return ""

    return strip_llm_reasoning(raw_text, strip_trailing=False)


def query_folder_audit_llm(
    audit: dict[str, Any],
    base_url: str,
    model: str,
    timeout: int = 120,
    lang: str = "ko",
    unlimited: bool = False,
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
        "top_app_flagged_items": (
            app_flagged if unlimited else app_flagged[:45]
        ),
    }
    system_prompt = (
        "당신은 소프트웨어 배포 전 보안 검수 전문가입니다. "
        "배포 예정 폴더의 일괄 정적 점검 결과를 보고, "
        "외부 배포 전에 반드시 확인·수정·제거해야 할 사항을 "
        "1) 최우선 조치 TOP 5 (시크릿/캐시 잔여물, 평문 핵심 .py, .pyd 보안 키워드 노출 등), "
        "2) 백신 오탐 가능 항목(.vbs, Cython .pyd 기본 임포트 등), "
        "3) 배포 준비도 종합 판정 순으로 간결하게 정리하세요."
    )
    body = {
        "model": model,
        "temperature": 0.2,
        "messages": _llm_messages(
            system_prompt,
            "다음 배포 폴더 일괄 점검 결과를 분석해 주세요:\n\n"
            f"```json\n{json.dumps(compact, ensure_ascii=False, indent=2)}\n```",
            lang,
        ),
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    effective_timeout = None if timeout <= 0 else (max(timeout, 300) if unlimited else timeout)
    try:
        with urllib.request.urlopen(req, timeout=effective_timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return strip_llm_reasoning(str(data["choices"][0]["message"]["content"]))
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return f"[LLM 연결 실패: {endpoint} — {exc}]"
    except (KeyError, IndexError, json.JSONDecodeError) as exc:
        return f"[LLM 응답 파싱 실패: {exc}]"


def _format_llm_http_error(exc: Exception) -> str:
    """Format HTTPError with server-supplied detail message when available."""
    if isinstance(exc, urllib.error.HTTPError):
        detail = ""
        try:
            raw = exc.read(1024).decode("utf-8", errors="replace").strip()
            if raw:
                try:
                    parsed = json.loads(raw)
                    err = parsed.get("error") if isinstance(parsed, dict) else None
                    if isinstance(err, dict) and err.get("message"):
                        detail = str(err["message"]).strip()
                    else:
                        detail = raw[:300]
                except json.JSONDecodeError:
                    detail = raw[:300]
        except Exception:
            detail = ""
        if detail:
            return f"{exc} ({detail})"
    return str(exc)


def query_local_llm(
    report: dict[str, Any],
    base_url: str,
    model: str,
    timeout: int = 120,
    lang: str = "ko",
    unlimited: bool = False,
    on_chunk: Callable[[str], None] | None = None,
) -> str:
    endpoint = base_url.rstrip("/") + "/chat/completions"
    system_prompt = (
        "당신은 방어·포렌식 전용 정적 파일 트리아지 분석가입니다. "
        "Decepticon 정적 메타데이터(해시, 헤더, 엔트로피/패커, 위험 API, 문자열)와 "
        "REA 보안 완화/서명 정보, CAPA 탐지 행위, FLOSS 난독화 문자열, YARA 룰 매칭 요약을 종합해 "
        "1) 파일 성격 요약, 2) 의심 지표(IOC · 행위 · 룰 매칭), "
        "3) 오탐 가능성 여부, "
        "4) 권장 후속 조치(격리/추가 확인)를 간결하고 객관적으로 정리하세요. "
        "적용 불가(not_applicable) 또는 생략(skipped)된 도구는 실제 위험 탐지와 구분해 명확히 표기하고, "
        "파일 경로·SHA-256·발견된 함수/심볼명은 정확히 인용하세요."
    )
    effective_timeout = None if timeout <= 0 else (max(timeout, 300) if unlimited else timeout)

    def _send_once(compact_mode: bool) -> str:
        compact_report = build_llm_triage_payload(report, unlimited=not compact_mode)
        user_payload = json.dumps(compact_report, ensure_ascii=False, indent=2)
        if compact_mode and len(user_payload) > 24000:
            user_payload = user_payload[:24000] + "\n... (truncated)"
        body: dict[str, Any] = {
            "model": model,
            "temperature": 0.2,
            "messages": _llm_messages(
                system_prompt,
                "다음 정적 분석 결과를 방어 관점에서 평가해 주세요:\n\n"
                f"```json\n{user_payload}\n```",
                lang,
            ),
        }
        if on_chunk is not None:
            body["stream"] = True
        req = urllib.request.Request(
            endpoint,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=effective_timeout) as resp:
            content_type = str(resp.headers.get("Content-Type") or "").lower()
            if on_chunk is not None and "text/event-stream" in content_type:
                chunks: list[str] = []
                emitted_len = 0
                for raw_line in resp:
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if data_str == "[DONE]":
                        break
                    try:
                        evt = json.loads(data_str)
                    except json.JSONDecodeError:
                        continue
                    choices = evt.get("choices") or []
                    if not choices:
                        continue
                    delta = choices[0].get("delta") or {}
                    piece = delta.get("content")
                    if piece:
                        chunks.append(piece)
                        visible = _extract_streaming_visible_text("".join(chunks))
                        if len(visible) > emitted_len:
                            on_chunk(visible[emitted_len:])
                            emitted_len = len(visible)
                if chunks:
                    return strip_llm_reasoning("".join(chunks))
                return ""
            data = json.loads(resp.read().decode("utf-8"))
        content = strip_llm_reasoning(str(data["choices"][0]["message"]["content"]))
        if on_chunk is not None and content:
            on_chunk(content)
        return content

    try:
        try:
            return _send_once(compact_mode=not unlimited)
        except urllib.error.HTTPError as exc:
            if unlimited and exc.code == 400:
                return _send_once(compact_mode=True)
            raise
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return f"[LLM 연결 실패: {endpoint} — {_format_llm_http_error(exc)}]"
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
        "Get-NetTCPConnection -State Listen -ErrorAction Stop | "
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
    except (OSError, subprocess.SubprocessError) as exc:
        raise OSError(f"Could not collect listening ports: {exc}") from exc
    if proc.returncode != 0:
        raise OSError(f"Could not collect listening ports: {proc.stderr.strip() or 'PowerShell failed'}")
    raw = proc.stdout.strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise OSError(f"Could not parse listening ports: {exc}") from exc
    result = parsed if isinstance(parsed, list) else [parsed]
    if any(not isinstance(item, dict) for item in result):
        raise OSError("Invalid listening port data.")
    return result


def _scan_recent_downloads(limit: int = 12, *, max_analysis_bytes: int | None = None) -> list[dict[str, Any]]:
    analysis_limit = _static_analysis_limit(max_analysis_bytes)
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
        file_stat = p.stat()
        size = file_stat.st_size
        risk = 0
        flags: list[str] = []
        rep: dict[str, Any] | None = None
        if p.suffix.lower() in {".vbs", ".ps1", ".bat", ".cmd"} and size <= min(2 * 1024 * 1024, analysis_limit):
            rep = analyze_file(p, max_analysis_bytes=analysis_limit)
            risk = rep["symbols"].get("risk_score", 0)
            if p.suffix.lower() == ".vbs":
                flags.append("VBS_주의")
            if rep.get("security_hints"):
                flags.append(f"보안키워드({len(rep['security_hints'])})")
        elif p.suffix.lower() in {".exe", ".dll"} and size <= min(15 * 1024 * 1024, analysis_limit):
            rep = analyze_file(p, max_analysis_bytes=analysis_limit)
            risk = rep["symbols"].get("risk_score", 0)
            if rep["packer"].get("likely_packed"):
                flags.append("패킹의심")
        if rep is None:
            if size > analysis_limit and p.suffix.lower() in {".vbs", ".ps1", ".bat", ".cmd", ".exe", ".dll"}:
                flags.append(f"미검사 (Decepticon 제한: {_static_analysis_limit_text(analysis_limit)})")
            else:
                flags.append("미검사 (파일 형식 또는 크기 제한)")
        if risk > 0:
            flags.append(f"위험API({risk})")
        out.append(
            {
                "name": p.name,
                "path": str(p),
                "size_bytes": size,
                "mtime_ns": rep["mtime_ns"] if rep else file_stat.st_mtime_ns,
                "hash_algorithm": "SHA-256" if rep else "",
                "hash_algorithms": ["SHA-256", "SHA-512"] if rep else [],
                "sha256": rep.get("sha256", "") if rep else "",
                "sha512": rep.get("sha512", "") if rep else "",
                "risk_score": risk,
                "flags": flags if flags else ["양호"],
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


def inspect_local_pc(*, max_analysis_bytes: int | None = None) -> dict[str, Any]:
    """Read-only self-inspection of listening ports, startup entries, tasks, firewall, and Downloads."""
    analysis_limit = _static_analysis_limit(max_analysis_bytes)
    ports = _read_listening_ports()
    exposed_ports = [
        p for p in ports if p.get("address") not in {"127.0.0.1", "::1"}
    ]
    run_entries = _read_run_registry_entries()
    startup_files = _read_startup_folder_entries()
    scheduled_tasks = _read_scheduled_tasks()
    firewall_allow = _read_firewall_allow_rules()
    downloads = _scan_recent_downloads(max_analysis_bytes=analysis_limit)
    return {
        "kind": "local_pc_audit",
        "hash_algorithm": "SHA-256",
        "hash_algorithms": ["SHA-256", "SHA-512"],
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
    lang: str = "ko",
    unlimited: bool = False,
) -> str:
    endpoint = base_url.rstrip("/") + "/chat/completions"
    system_prompt = (
        "당신은 Windows 데스크톱 보안 감사 전문가입니다. "
        "사용자의 PC에서 읽기 전용으로 수집한 열린 포트, 시작프로그램(Run 레지스트리/Startup), Downloads 최근 파일을 보고 "
        "1) 외부로 열린 포트(0.0.0.0/::) 중 주의할 항목, "
        "2) 시작프로그램 중 출처 확인이 필요한 항목, "
        "3) Downloads 최근 실행/스크립트 파일 중 주의 항목, "
        "4) 전반적인 PC 보안 상태 요약을 간결하게 정리하세요."
    )
    body = {
        "model": model,
        "temperature": 0.2,
        "messages": _llm_messages(
            system_prompt,
            "다음 내 PC 빠른 점검 결과를 평가해 주세요:\n\n"
            f"```json\n{json.dumps(pc_audit, ensure_ascii=False, indent=2)}\n```",
            lang,
        ),
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    effective_timeout = None if timeout <= 0 else (max(timeout, 300) if unlimited else timeout)
    try:
        with urllib.request.urlopen(req, timeout=effective_timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return strip_llm_reasoning(str(data["choices"][0]["message"]["content"]))
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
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
        "--lang",
        default=os.environ.get("DECEPTICON_LOCAL_LLM_LANG", "ko"),
        choices=tuple(LLM_OUTPUT_LANGUAGE_INSTRUCTIONS),
        help="로컬 LLM 요약 출력 언어 (기본: ko)",
    )
    parser.add_argument(
        "--unlimited",
        action="store_true",
        help="폴더 파일 수와 LLM 입력 축소 제한을 해제",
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
    parser.add_argument(
        "--all-tools",
        action="store_true",
        help="단일 파일 분석 시 5개 도구(decepticon,rea,capa,floss,yara) 순차 실행",
    )
    parser.add_argument(
        "--tools",
        default="",
        help="단일 파일 분석 시 실행할 도구 목록 (쉼표 구분: decepticon,rea,capa,floss,yara)",
    )
    parser.add_argument("--capa-exe", default="", help="CAPA 실행 파일 경로")
    parser.add_argument("--floss-exe", default="", help="FLOSS 실행 파일 경로")
    parser.add_argument("--yara-exe", default="", help="YARA 실행 파일 경로")
    parser.add_argument("--yara-rules", default="", help="YARA 룰 폴더 경로")
    parser.add_argument(
        "--no-safe-copy",
        action="store_true",
        help="임시 복사본 대신 원본 파일 직접 읽기 전용 분석",
    )
    parser.add_argument(
        "--dev-check",
        action="store_true",
        help="전체 JSON 대신 위험 점수 근거와 개발자 배포 전 보안·오탐 자가 점검만 출력",
    )
    args = parser.parse_args()

    target = Path(args.target).expanduser().resolve()
    if target.is_dir():
        report = audit_directory(
            target,
            respect_gitignore=args.respect_gitignore,
            source_only=args.source_only,
            max_files=None if args.unlimited else 1500,
        )
        print("=== [1] 폴더 일괄 점검 결과 ===")
        print(json.dumps(report, ensure_ascii=False, indent=2))
        summary = ""
        if args.llm_url:
            summary = query_folder_audit_llm(
                report,
                base_url=args.llm_url,
                model=args.model,
                lang=args.lang,
                unlimited=args.unlimited,
            )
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

    rea_data: dict[str, Any] | None = None
    if args.all_tools or args.tools.strip():
        selected: list[str] = (
            list(ALL_PIPELINE_TOOLS)
            if args.all_tools
            else [t.strip().lower() for t in args.tools.split(",") if t.strip()]
        )
        exec_paths = {
            "capa": args.capa_exe,
            "floss": args.floss_exe,
            "yara": args.yara_exe,
        }
        analysis = run_selected_pipeline(
            target,
            selected,
            exec_paths,
            args.yara_rules,
            use_safe_copy=not args.no_safe_copy,
        )
        report = analysis["report"]
        rea_data = analysis.get("rea")
        if args.dev_check:
            risk_exp = explain_triage_risk(report, rea_data)
            print("=== [위험 점수 산정 근거 및 맥락] ===")
            for note in risk_exp["context_notes"]:
                print(f"- {note}")
            print("\n" + build_developer_release_checklist(report, rea_data)["formatted_text"])
        else:
            print("=== [1] 5-Tool 파이프라인 분석 결과 ===")
            print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        report = analyze_file(target, min_str_len=args.min_str_len)
        if args.dev_check:
            risk_exp = explain_triage_risk(report)
            print("=== [위험 점수 산정 근거 및 맥락] ===")
            for note in risk_exp["context_notes"]:
                print(f"- {note}")
            print("\n" + build_developer_release_checklist(report)["formatted_text"])
        else:
            print("=== [1] 정적 분석 결과 (Decepticon Reversing Modules) ===")
            print(json.dumps(report, ensure_ascii=False, indent=2))

    summary = ""
    if args.llm_url:
        print(f"\n=== [2] 로컬 LLM 트리아지 요약 ({args.model} @ {args.llm_url}) ===")
        summary = query_local_llm(
            report,
            base_url=args.llm_url,
            model=args.model,
            lang=args.lang,
            unlimited=args.unlimited,
        )
        print(summary)

    if args.out:
        out_path = Path(args.out).expanduser().resolve()
        ext = out_path.suffix.lower()
        if ext == ".html":
            written = export_html_bundle(out_path, report, summary)
            print(f"\n[저장 완료] {', '.join(str(p) for p in written)}")
        elif ext == ".md":
            write_atomic_bytes(out_path, render_markdown_report(report, summary).encode("utf-8"))
            print(f"\n[저장 완료] {out_path}")
        else:
            write_atomic_bytes(out_path, json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8"))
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
