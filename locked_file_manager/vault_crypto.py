"""Vault binary masking container helpers (STVAULT1)."""

from __future__ import annotations

import ctypes
import hashlib
import os
import tempfile
from pathlib import Path

VAULT_MAGIC = b"STVAULT1"
KEY_LEN = 32
_FILE_ATTRIBUTE_HIDDEN = 0x2


def xor_bytes(data: bytes, key: bytes, offset: int) -> bytes:
    """Mask/unmask data with repeating key at byte offset."""
    klen = len(key)
    return bytes(b ^ key[(offset + i) % klen] for i, b in enumerate(data))


def write_atomic_bytes(target: Path, payload: bytes) -> None:
    """Atomically write bytes with fsync."""
    resolved = target.resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="vault-idx-", dir=resolved.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, resolved)
    finally:
        tmp_path.unlink(missing_ok=True)


def hide_dir_if_windows(vault_dir: Path) -> None:
    """Set hidden attribute on Windows vault directory."""
    if os.name != "nt":
        return
    try:
        attrs = ctypes.windll.kernel32.GetFileAttributesW(str(vault_dir))
        if attrs != 0xFFFFFFFF and not (attrs & _FILE_ATTRIBUTE_HIDDEN):
            ctypes.windll.kernel32.SetFileAttributesW(
                str(vault_dir), attrs | _FILE_ATTRIBUTE_HIDDEN
            )
    except OSError:
        pass


def pack_to_vault(ext_src: str, vault_file: Path) -> str:
    """Mask file bytes with STVAULT1 header + random XOR key; return SHA-256."""
    key = os.urandom(KEY_LEN)
    src_hash = hashlib.sha256()
    offset = 0
    with open(ext_src, "rb") as src, open(vault_file, "wb") as dst:
        dst.write(VAULT_MAGIC)
        dst.write(key)
        while True:
            chunk = src.read(65536)
            if not chunk:
                break
            src_hash.update(chunk)
            dst.write(xor_bytes(chunk, key, offset))
            offset += len(chunk)
        dst.flush()
        os.fsync(dst.fileno())
    return src_hash.hexdigest()


def verify_vault_sha256(vault_file: Path) -> str:
    """Stream-unmask vault file and return SHA-256."""
    with open(vault_file, "rb") as f:
        if f.read(len(VAULT_MAGIC)) != VAULT_MAGIC:
            raise ValueError("유효하지 않은 격리 금고 헤더입니다.")
        key = f.read(KEY_LEN)
        if len(key) != KEY_LEN:
            raise ValueError("손상된 격리 금고 키입니다.")
        h = hashlib.sha256()
        offset = 0
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(xor_bytes(chunk, key, offset))
            offset += len(chunk)
        return h.hexdigest()
