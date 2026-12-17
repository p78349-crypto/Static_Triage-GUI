"""Install pinned Windows analysis tools into the app-managed directory."""

from __future__ import annotations

import hashlib
import os
import platform
from pathlib import Path
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile


ROOT = Path(__file__).resolve().parent / "managed_tools"
RULE_COMMIT = "d7a5997ee848858c34fdacc421e85f781ada0078"
RULE_BASE = (
    "https://raw.githubusercontent.com/Yara-Rules/rules/"
    f"{RULE_COMMIT}/"
)
TOOLS = {
    "capa": (
        "https://github.com/mandiant/capa/releases/download/"
        "v10.0.0/capa-v10.0.0-windows.zip",
        "8712991044321dbb2a5b0d60f7a5327a50c9c30a295e7ddb5c1088cb17fb59df",
        "capa.exe",
        "edda89c65a445ce45b35959459932880d78b9f886065336eb3d1e38152b6c01f",
    ),
    "floss": (
        "https://github.com/mandiant/flare-floss/releases/download/"
        "v3.2.0/floss-v3.2.0-windows.zip",
        "c0c73bb99d043fedd8e913038b65d1591fd6308cd938d8a91df87b733b369af5",
        "floss.exe",
        "944d876e3ce4b4190a58cce6a0c96a5cdc47db40b75d86d717ffe612bde88ca3",
    ),
    "yara": (
        "https://github.com/VirusTotal/yara/releases/download/"
        "v4.6.0/yara-4.6.0-2443-win64.zip",
        "5e7124f173ed442458429ac0f79a4db2c024cc183c595737d477a7575d81e6dc",
        "yara64.exe",
        "6b4897b945f408080645ec06e2d2540f067a57a68d5e5830781cdc1d88fc41e2",
    ),
}
RULE_FILES = {
    "APT_APT1.yar": (
        RULE_BASE + "malware/APT_APT1.yar",
        "97c00fcb1316e1db68918f639b6f1acb5db0169afe3a6d472504d8868ec6d1d1",
    ),
    "LICENSE": (
        RULE_BASE + "LICENSE",
        "c03cea027b4b40e4402fabd08557736727ec3d5bc54ad64ab6472de432198cad",
    ),
}
MAX_DOWNLOAD_BYTES = 100 * 1024 * 1024
MAX_EXE_BYTES = 150 * 1024 * 1024


def file_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, target: Path, expected: str) -> None:
    request = urllib.request.Request(
        url, headers={"User-Agent": "Static-Triage-Installer"}
    )
    digest = hashlib.sha256()
    total = 0
    with urllib.request.urlopen(request, timeout=60) as response:
        with target.open("xb") as output:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_DOWNLOAD_BYTES:
                    raise ValueError(f"Download too large: {url}")
                digest.update(chunk)
                output.write(chunk)
    if digest.hexdigest() != expected:
        raise ValueError(f"SHA-256 mismatch: {url}")


def verify_executable(path: Path, expected: str) -> None:
    if not path.is_file() or file_hash(path) != expected:
        raise ValueError(f"Executable missing or SHA-256 mismatch: {path}")
    result = subprocess.run(
        [str(path), "--version"],
        capture_output=True,
        timeout=30,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode:
        raise RuntimeError(f"Version check failed: {path}")


def _is_link(path: Path) -> bool:
    is_junction = getattr(path, "is_junction", None)
    return path.is_symlink() or bool(is_junction and is_junction())


def install_binary(root: Path, name: str) -> Path:
    url, archive_hash, member, executable_hash = TOOLS[name]
    target = root / name
    executable = target / member
    if target.exists() or _is_link(target):
        if _is_link(target):
            raise ValueError(f"Managed tool directory is a link: {target}")
        verify_executable(executable, executable_hash)
        return executable
    with tempfile.TemporaryDirectory(prefix=f".{name}-", dir=root) as temp:
        temporary = Path(temp)
        archive = temporary / "download.zip"
        download(url, archive, archive_hash)
        staged = temporary / "install"
        staged.mkdir()
        with zipfile.ZipFile(archive) as package:
            info = package.getinfo(member)
            if info.is_dir() or info.file_size > MAX_EXE_BYTES:
                raise ValueError(f"Invalid executable in archive: {member}")
            with (
                package.open(info) as source,
                (staged / member).open("xb") as out,
            ):
                shutil.copyfileobj(source, out)
        verify_executable(staged / member, executable_hash)
        staged.rename(target)
    verify_executable(executable, executable_hash)
    return executable


def verify_rules(rules: Path, yara: Path) -> None:
    for name, (_, expected) in RULE_FILES.items():
        path = rules / name
        if not path.is_file() or file_hash(path) != expected:
            raise ValueError(f"Rule file missing or SHA-256 mismatch: {path}")
    with tempfile.TemporaryDirectory(prefix="triage-yara-check-") as temp:
        target = Path(temp) / "empty.bin"
        target.write_bytes(b"")
        result = subprocess.run(
            [str(yara), str(rules / "APT_APT1.yar"), str(target)],
            capture_output=True,
            timeout=30,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    if result.returncode:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"YARA rule check failed: {detail}")


def install_rules(root: Path, yara: Path) -> Path:
    target = root / "yara-rules"
    if target.exists() or _is_link(target):
        if _is_link(target):
            raise ValueError(f"Managed rules directory is a link: {target}")
        verify_rules(target, yara)
        return target
    with tempfile.TemporaryDirectory(prefix=".rules-", dir=root) as temp:
        staged = Path(temp) / "install"
        staged.mkdir()
        for name, (url, expected) in RULE_FILES.items():
            download(url, staged / name, expected)
        verify_rules(staged, yara)
        staged.rename(target)
    verify_rules(target, yara)
    return target


def install_floss_venv(root: Path) -> Path:
    """Install flare-floss==3.2.0 into managed_tools/floss_venv so signed python.exe runs it."""
    venv_dir = root / "floss_venv"
    py_exe = venv_dir / "Scripts" / "python.exe"
    if not py_exe.is_file():
        subprocess.run([sys.executable, "-m", "venv", str(venv_dir)], check=True)
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    subprocess.run(
        [str(py_exe), "-m", "pip", "install", "flare-floss==3.2.0"],
        check=True,
        env=env,
    )
    subprocess.run([str(py_exe), "-m", "floss", "--version"], check=True)
    return py_exe


def main(argv: list[str] | None = None) -> None:
    if os.name != "nt" or platform.machine().lower() not in ("amd64", "x86_64"):
        raise RuntimeError("This installer requires 64-bit x86 Windows.")
    if _is_link(ROOT):
        raise ValueError(f"Managed tools directory is a link: {ROOT}")
    args = list(sys.argv[1:] if argv is None else argv)
    use_floss_venv = "--floss-venv" in args
    ROOT.mkdir(exist_ok=True)
    installed = {}
    for name in TOOLS:
        if name == "floss" and use_floss_venv:
            continue
        print(f"{name.upper()} 설치 및 확인 중...", flush=True)
        installed[name] = install_binary(ROOT, name)
    if use_floss_venv:
        print("FLOSS Python 모듈(floss_venv) 설치 및 확인 중...", flush=True)
        installed["floss"] = install_floss_venv(ROOT)
    print("제한된 YARA 시작 규칙 설치 및 확인 중...", flush=True)
    install_rules(ROOT, installed["yara"])
    print("설치 완료. 도구 인식을 위해 앱을 다시 실행하세요.", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (
        OSError, ValueError, RuntimeError, subprocess.SubprocessError
    ) as exc:
        print(f"설치 실패: {exc}", flush=True)
        raise SystemExit(1) from exc
