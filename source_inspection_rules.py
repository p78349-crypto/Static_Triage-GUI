"""Patterns used by the non-executing Python source inspector."""

from __future__ import annotations

import ast
import re

_SECRET_NAME = re.compile(
    r"(?:api[_-]?key|secret|password|passwd|token|credential|access[_-]?key)",
    re.IGNORECASE,
)
_SECRET_PLACEHOLDER = re.compile(
    r"^(?:|none|null|changeme|change[_ -]?me|example|sample|"
    r"your[_ -].*|replace[_ -].*|xxx+|\*+)$",
    re.IGNORECASE,
)
_KNOWN_SECRET = re.compile(
    r"AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|"
    r"sk-[A-Za-z0-9]{20,}"
)

_DYNAMIC_CALLS = {"eval", "exec", "compile", "__import__"}
_COMMAND_CALLS = {
    "os.system",
    "os.popen",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.Popen",
    "subprocess.run",
}
_NETWORK_CALLS = {
    "httpx.get",
    "httpx.post",
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.request",
    "urllib.request.urlopen",
    "urllib.request.urlretrieve",
    "torch.hub.download_url_to_file",
    "torch.hub.load_state_dict_from_url",
    "huggingface_hub.hf_hub_download",
    "huggingface_hub.snapshot_download",
    "urlopen",
    "urlretrieve",
}
_FILE_MUTATION_CALLS = {
    "os.mkdir",
    "os.makedirs",
    "os.remove",
    "os.rename",
    "os.replace",
    "os.rmdir",
    "os.unlink",
    "pathlib.Path.mkdir",
    "pathlib.Path.rmdir",
    "pathlib.Path.unlink",
    "pathlib.Path.write_bytes",
    "pathlib.Path.write_text",
    "shutil.copy",
    "shutil.copy2",
    "shutil.move",
    "shutil.rmtree",
    "shutil.copyfile",
    "shutil.copytree",
}
_FILE_MUTATION_LEAVES = {
    "mkdir",
    "rmdir",
    "unlink",
    "write_bytes",
    "write_text",
}
_SENSITIVE_PICKLE_CALLS = {
    "pickle.load",
    "pickle.loads",
    "marshal.loads",
    "torch.load",
    "torch.serialization.load",
}
_MAX_FINDINGS = 500
_SOURCE_ERRORS = (
    SyntaxError,
    UnicodeError,
    LookupError,
    ValueError,
    RecursionError,
)


def _call_name(node: ast.expr) -> str:
    parts: list[str] = []
    current: ast.expr = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
    return ".".join(reversed(parts))


def _is_main_guard(node: ast.expr) -> bool:
    if not isinstance(node, ast.Compare) or len(node.ops) != 1:
        return False
    left = node.left
    right = node.comparators[0]
    forward = (
        isinstance(left, ast.Name)
        and left.id == "__name__"
        and isinstance(right, ast.Constant)
        and right.value == "__main__"
    )
    reverse = (
        isinstance(right, ast.Name)
        and right.id == "__name__"
        and isinstance(left, ast.Constant)
        and left.value == "__main__"
    )
    return isinstance(node.ops[0], ast.Eq) and (forward or reverse)
