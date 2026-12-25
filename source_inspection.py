"""Non-executing static checks for Python source files."""

from __future__ import annotations

import ast
import io
import sys
import tokenize
from pathlib import Path
from typing import Any

from source_inspection_rules import (
    _COMMAND_CALLS, _DYNAMIC_CALLS, _FILE_MUTATION_CALLS,
    _FILE_MUTATION_LEAVES, _KNOWN_SECRET, _MAX_FINDINGS,
    _NETWORK_CALLS, _SECRET_NAME, _SECRET_PLACEHOLDER,
    _SOURCE_ERRORS, _SENSITIVE_PICKLE_CALLS, _call_name, _is_main_guard,
)


_BENIGN_IMPORT_TIME_CALLS = frozenset(
    {
        "logging.getLogger",
        "getLogger",
        "logging.NullHandler",
        "re.compile",
        "Path",
        "pathlib.Path",
        "Path.cwd",
        "Path.home",
        "str",
        "os.path.join",
        "os.path.dirname",
        "os.path.abspath",
        "os.path.realpath",
        "os.environ.get",
        "os.getenv",
        "threading.Lock",
        "threading.RLock",
        "threading.Event",
        "collections.namedtuple",
        "namedtuple",
        "collections.defaultdict",
        "defaultdict",
        "collections.Counter",
        "Counter",
        "dataclasses.field",
        "field",
        "typing.TypeVar",
        "TypeVar",
        "typing.Final",
        "typing.NewType",
        "functools.lru_cache",
        "functools.cache",
        "argparse.ArgumentParser",
    }
)


def classify_source_finding(category: str, detail: str) -> tuple[str, bool]:
    """Classify a Python AST finding into (severity, likely_benign)."""
    if category in {"hardcoded_secret", "dangerous_deserialization", "dynamic_code"}:
        return "high", False
    if category in {"external_command", "network_or_download"}:
        return "caution", False
    if category == "file_write_or_delete":
        return "review", False
    if category == "import_time_execution":
        normalized = detail.strip()
        leaf = normalized.rsplit(".", 1)[-1]
        if (
            normalized in _BENIGN_IMPORT_TIME_CALLS
            or (normalized.endswith(".getLogger") and leaf == "getLogger")
            or normalized.endswith(".resolve")
            or normalized.endswith(".expanduser")
        ):
            return "info", True
        return "review", False
    return "review", False


class _PythonSourceVisitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.findings: list[dict[str, Any]] = []
        self.imports: list[str] = []
        self.relative_imports: list[str] = []
        self.function_depth = 0
        self.main_guard_depth = 0
        self.findings_truncated = False

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            name = (alias.name or "").strip()
            if name and name not in self.imports:
                self.imports.append(name)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = (node.module or "").strip()
        if node.level and node.level > 0:
            label = "." * node.level + mod
            if label and label not in self.relative_imports:
                self.relative_imports.append(label)
        elif mod and mod not in self.imports:
            self.imports.append(mod)
        self.generic_visit(node)

    def _add(
        self,
        category: str,
        node: ast.AST,
        detail: str,
        *,
        line: int | None = None,
    ) -> None:
        if len(self.findings) >= _MAX_FINDINGS:
            self.findings_truncated = True
            return
        severity, likely_benign = classify_source_finding(category, detail)
        self.findings.append(
            {
                "category": category,
                "severity": severity,
                "likely_benign": likely_benign,
                "line": (
                    line
                    if line is not None
                    else getattr(node, "lineno", 0)
                ),
                "detail": detail,
            }
        )

    def _visit_definition(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> None:
        for expression in (
            *node.decorator_list,
            *node.args.defaults,
            *(value for value in node.args.kw_defaults if value is not None),
            *(
                arg.annotation
                for arg in (
                    *node.args.posonlyargs,
                    *node.args.args,
                    *node.args.kwonlyargs,
                )
                if arg.annotation is not None
            ),
        ):
            self.visit(expression)
        if node.args.vararg and node.args.vararg.annotation:
            self.visit(node.args.vararg.annotation)
        if node.args.kwarg and node.args.kwarg.annotation:
            self.visit(node.args.kwarg.annotation)
        if node.returns:
            self.visit(node.returns)
        self.function_depth += 1
        for statement in node.body:
            self.visit(statement)
        self.function_depth -= 1

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_definition(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_definition(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for value in (*node.args.defaults, *node.args.kw_defaults):
            if value is not None:
                self.visit(value)
        self.function_depth += 1
        self.visit(node.body)
        self.function_depth -= 1

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for expression in (*node.decorator_list, *node.bases, *node.keywords):
            self.visit(expression)
        for statement in node.body:
            self.visit(statement)

    def visit_If(self, node: ast.If) -> None:
        self.visit(node.test)
        if _is_main_guard(node.test):
            self.main_guard_depth += 1
            for statement in node.body:
                self.visit(statement)
            self.main_guard_depth -= 1
        else:
            for statement in node.body:
                self.visit(statement)
        for statement in node.orelse:
            self.visit(statement)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self._check_secret(target, node.value, node)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._check_secret(node.target, node.value, node)
        self.generic_visit(node)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self._check_secret(node.target, node.value, node)
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        for key, value in zip(node.keys, node.values):
            if (
                isinstance(key, ast.Constant)
                and isinstance(key.value, str)
                and _SECRET_NAME.search(key.value)
            ):
                self._check_secret(ast.Name(id=key.value), value, node)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node.func)
        leaf = name.rsplit(".", 1)[-1]
        if leaf in _DYNAMIC_CALLS and name != "re.compile":
            self._add("dynamic_code", node, name)
        if name in _COMMAND_CALLS:
            self._add("external_command", node, name)
        if name in _NETWORK_CALLS or name.endswith(".from_pretrained") or (
            name.startswith("requests.") and leaf in {"delete", "head", "patch"}
        ):
            self._add("network_or_download", node, name)
        if (
            name in _FILE_MUTATION_CALLS
            or leaf in _FILE_MUTATION_LEAVES
            or self._is_write_open(name, node)
        ):
            self._add("file_write_or_delete", node, name)
        if name in _SENSITIVE_PICKLE_CALLS:
            self._add("dangerous_deserialization", node, name)
        for keyword in node.keywords:
            if keyword.arg and _SECRET_NAME.search(keyword.arg):
                self._check_secret(
                    ast.Name(id=keyword.arg),
                    keyword.value,
                    node,
                )
        if self.function_depth == 0 and self.main_guard_depth == 0:
            self._add("import_time_execution", node, name or "call")
        self.generic_visit(node)

    def _check_secret(
        self,
        target: ast.expr,
        value: ast.expr | None,
        node: ast.AST,
    ) -> None:
        if value is None or not isinstance(value, ast.Constant):
            return
        if not isinstance(value.value, str):
            return
        names = self._target_names(target)
        secret_name = any(_SECRET_NAME.search(name) for name in names)
        secret_value = bool(_KNOWN_SECRET.search(value.value))
        value_text = value.value.strip()
        if (
            secret_name
            and len(value_text) >= 4
            and not _SECRET_PLACEHOLDER.fullmatch(value_text)
        ):
            self._add("hardcoded_secret", node, "sensitive variable assignment")
        elif secret_value:
            self._add("hardcoded_secret", node, "known token format")

    @staticmethod
    def _target_names(target: ast.expr) -> list[str]:
        if isinstance(target, ast.Name):
            return [target.id]
        if isinstance(target, ast.Attribute):
            return [target.attr]
        if isinstance(target, (ast.Tuple, ast.List)):
            return [
                name
                for item in target.elts
                for name in _PythonSourceVisitor._target_names(item)
            ]
        return []

    @staticmethod
    def _is_write_open(name: str, node: ast.Call) -> bool:
        if name != "open" and not name.endswith(".open"):
            return False
        mode: ast.expr | None = None
        if len(node.args) > 1:
            mode = node.args[1]
        for keyword in node.keywords:
            if keyword.arg == "mode":
                mode = keyword.value
        return (
            isinstance(mode, ast.Constant)
            and isinstance(mode.value, str)
            and any(flag in mode.value for flag in ("w", "a", "x", "+"))
        )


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


def inspect_python_source(
    target: Path,
    *,
    max_bytes: int,
) -> dict[str, Any]:
    """Parse and inspect Python source without importing or executing it."""
    try:
        raw = _read_bounded_bytes(target, max_bytes)
    except OSError as exc:
        return {
            "status": "error",
            "format": "python",
            "findings": [],
            "error": f"{type(exc).__name__}: {exc}",
        }

    if len(raw) > max_bytes:
        return {
            "status": "limited",
            "format": "python",
            "size_bytes": len(raw),
            "findings": [],
            "error": f"Source exceeds the {max_bytes}-byte inspection limit.",
        }

    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
        source = raw.decode(encoding)
        tree = ast.parse(source, filename=str(target))
        visitor = _PythonSourceVisitor()
        visitor.visit(tree)
    except _SOURCE_ERRORS as exc:
        return {
            "status": "error",
            "format": "python",
            "size_bytes": len(raw),
            "findings": [],
            "error": f"{type(exc).__name__}: {exc}",
        }

    secret_lines = {
        finding["line"]
        for finding in visitor.findings
        if finding["category"] == "hardcoded_secret"
    }
    line = 1
    last_position = 0
    for match in _KNOWN_SECRET.finditer(source):
        if len(visitor.findings) >= _MAX_FINDINGS:
            visitor.findings_truncated = True
            break
        line += source.count("\n", last_position, match.start())
        last_position = match.start()
        if line not in secret_lines:
            visitor._add(
                "hardcoded_secret",
                tree,
                "token-like value",
                line=line,
            )
            secret_lines.add(line)

    counts: dict[str, int] = {}
    severity_counts: dict[str, int] = {"high": 0, "caution": 0, "review": 0, "info": 0}
    for finding in visitor.findings:
        category = str(finding["category"])
        counts[category] = counts.get(category, 0) + 1
        sev = str(finding.get("severity") or "review")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    dependencies = _classify_python_dependencies(
        target, visitor.imports, visitor.relative_imports
    )
    return {
        "status": "ok",
        "format": "python",
        "size_bytes": len(raw),
        "finding_count": len(visitor.findings),
        "findings_truncated": visitor.findings_truncated,
        "counts": counts,
        "severity_counts": severity_counts,
        "dependencies": dependencies,
        "findings": visitor.findings,
        "execution_performed": False,
    }


def _classify_python_dependencies(
    target: Path,
    imports: list[str],
    relative_imports: list[str],
    max_items: int = 40,
) -> dict[str, list[str]]:
    stdlib_names = getattr(sys, "stdlib_module_names", frozenset())
    base_dir = target.parent
    stdlib: list[str] = []
    local: list[str] = list(relative_imports)
    external: list[str] = []
    for mod in imports:
        top = mod.split(".", 1)[0]
        if top in stdlib_names:
            if mod not in stdlib:
                stdlib.append(mod)
            continue
        rel = Path(*mod.split("."))
        is_local = (
            (base_dir / rel).with_suffix(".py").is_file()
            or (base_dir / rel / "__init__.py").is_file()
            or (base_dir / top).with_suffix(".py").is_file()
            or (base_dir / top / "__init__.py").is_file()
        )
        if is_local:
            if mod not in local:
                local.append(mod)
        elif mod not in external:
            external.append(mod)
    return {
        "stdlib": sorted(stdlib)[:max_items],
        "local": sorted(local)[:max_items],
        "external": sorted(external)[:max_items],
    }
