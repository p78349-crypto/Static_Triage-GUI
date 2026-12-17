"""Enterprise-only offline Ed25519 license check for HTML/Web report export."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import subprocess
import sys
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


PREFIX = "PHD-SER1"
PRODUCT_ID = "STATIC-TRIAGE"
REQUIRED_FEATURE = "web-export"
APP_ID = "web-export"


def app_root() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def license_paths(root: Path | None = None) -> tuple[Path, Path, Path]:
    base = root or app_root()
    state_file = base / ".serial_license" / f"{APP_ID}.activation.bin"
    serial_file = base / "licenses" / f"{APP_ID}.serial"
    pub_file = base / "license_keys" / "issuer-public.pem"
    if root is None and not pub_file.is_file() and getattr(sys, "frozen", False):
        bundled = Path(getattr(sys, "_MEIPASS", base)) / "license_keys" / "issuer-public.pem"
        if bundled.is_file():
            pub_file = bundled
    return state_file, serial_file, pub_file


def _base32_decode(text: str) -> bytes:
    cleaned = text.strip().upper().replace(".", "").replace(" ", "")
    cleaned = cleaned.replace("0", "O").replace("1", "I")
    if any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" for ch in cleaned):
        raise ValueError("Invalid serial characters.")
    padding = "=" * (-len(cleaned) % 8)
    try:
        decoded = base64.b32decode(cleaned + padding, casefold=False)
    except (ValueError, TypeError):
        raise ValueError("Invalid serial format.") from None
    canonical = base64.b32encode(decoded).decode("ascii").rstrip("=")
    if canonical != cleaned:
        raise ValueError("Invalid serial format.")
    return decoded


def _public_key(pub_file: Path | None = None) -> Ed25519PublicKey:
    path = pub_file or license_paths()[2]
    if not path.is_file():
        raise ValueError("Public key file not found.")
    public = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(public, Ed25519PublicKey):
        raise ValueError("Public key is not Ed25519.")
    return public


def _key_id(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return "ISSUER-" + hashlib.sha256(raw).hexdigest()[:12].upper()


def _wmic_value(args: list[str]) -> str:
    try:
        return subprocess.check_output(
            ["wmic", *args],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        ).strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def hwid_tag() -> str:
    machine_guid = ""
    if sys.platform == "win32":
        import winreg

        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
            ) as key:
                machine_guid = str(winreg.QueryValueEx(key, "MachineGuid")[0])
        except OSError:
            machine_guid = ""
    board = _wmic_value(["baseboard", "get", "serialnumber", "/value"])
    cpu = _wmic_value(["cpu", "get", "processorid", "/value"])
    digest = hashlib.sha256(
        "\n".join((machine_guid, board, cpu)).encode("utf-8")
    ).hexdigest()
    return hashlib.sha256(("PHD-HWID-1:" + digest).encode("utf-8")).hexdigest()[:24]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def verify_serial(serial: str, *, pub_file: Path | None = None) -> dict[str, Any]:
    text = "".join(serial.upper().split())
    if not text.startswith(PREFIX + "."):
        raise ValueError("Invalid serial prefix.")
    parts = text[len(PREFIX) + 1 :].split(".")
    if len(parts) != 2:
        raise ValueError("Invalid serial structure.")
    payload_bytes = _base32_decode(parts[0])
    signature = _base32_decode(parts[1])
    if len(signature) != 64:
        raise ValueError("Invalid signature length.")
    payload = json.loads(payload_bytes.decode("utf-8"))
    public = _public_key(pub_file)
    if payload.get("key_id") != _key_id(public):
        raise ValueError("Issuer key mismatch.")
    try:
        public.verify(signature, payload_bytes)
    except InvalidSignature:
        raise ValueError("Invalid serial signature.") from None
    return payload


def validate_payload(payload: dict[str, Any]) -> None:
    if payload.get("v") != 1:
        raise ValueError("Unsupported serial version.")
    if payload.get("product_id") != PRODUCT_ID:
        raise ValueError("Serial is not for Static_Triage-GUI Enterprise Web Export.")
    if not isinstance(payload.get("revision"), int):
        raise ValueError("Invalid serial revision.")
    activation_limit = payload.get("activation_limit", 3)
    if not isinstance(activation_limit, int) or activation_limit < 1:
        raise ValueError("Invalid activation limit.")
    features = payload.get("features")
    if not isinstance(features, list) or REQUIRED_FEATURE not in features:
        raise ValueError("Serial lacks 'web-export' enterprise permission.")
    valid_from = _parse_iso(payload["valid_from"])
    if valid_from > _utc_now():
        raise ValueError("Serial is not yet valid.")
    expires = payload.get("expires_at")
    if expires is not None and _parse_iso(expires) < _utc_now():
        raise ValueError("Serial has expired.")
    bound = payload.get("hwid_tag")
    if bound is not None and not hmac.compare_digest(bound, hwid_tag()):
        raise ValueError("Serial is bound to a different PC.")


def _state_key(public: Ed25519PublicKey) -> bytes:
    raw = public.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(
        b"PHD-ACT-STATE-1" + raw + APP_ID.encode("utf-8")
    ).digest()


def _encode_state(payload: dict[str, Any], pub_file: Path | None = None) -> bytes:
    body = json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    tag = hmac.new(_state_key(_public_key(pub_file)), body, hashlib.sha256).digest()
    return body + tag


def _decode_state(root: Path | None = None) -> dict[str, Any] | None:
    state_file, _, pub_file = license_paths(root)
    if not state_file.is_file() or not pub_file.is_file():
        return None
    blob = state_file.read_bytes()
    if len(blob) < 32:
        return None
    body, tag = blob[:-32], blob[-32:]
    expected = hmac.new(_state_key(_public_key(pub_file)), body, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        return None
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def activate_web_export(serial: str, *, root: Path | None = None) -> tuple[bool, str]:
    state_file, _, pub_file = license_paths(root)
    try:
        payload = verify_serial(serial, pub_file=pub_file)
        validate_payload(payload)
    except (ValueError, json.JSONDecodeError, OSError, KeyError) as exc:
        return False, str(exc)

    state = _decode_state(root)
    current_id = hwid_tag()
    activation_limit = int(payload.get("activation_limit", 3))
    if state is not None:
        if state.get("license_id") != payload.get("license_id"):
            return False, "Another enterprise license is already active."
        if payload["revision"] < state.get("revision", 0):
            return False, "Cannot downgrade to an older serial revision."
        devices = state.get("devices")
        if not isinstance(devices, list):
            devices = [current_id]
        else:
            devices = [item for item in devices if isinstance(item, str) and item]
        if current_id not in devices:
            if len(devices) >= activation_limit:
                return False, f"Activation limit ({activation_limit}) exceeded."
            devices.append(current_id)
    else:
        devices = [current_id]

    serial_hash = hashlib.sha256(serial.encode("utf-8")).hexdigest()
    next_state = {
        "v": 1,
        "license_id": payload["license_id"],
        "product_id": payload["product_id"],
        "app_id": APP_ID,
        "revision": payload["revision"],
        "expires_at": payload.get("expires_at"),
        "features": payload["features"],
        "activation_limit": activation_limit,
        "devices": devices,
        "serial_hash": serial_hash,
    }
    state_file.parent.mkdir(parents=True, exist_ok=True)
    state_file.write_bytes(_encode_state(next_state, pub_file))
    return True, "Enterprise Web Export license activated."


def is_web_export_licensed(*, root: Path | None = None) -> tuple[bool, str]:
    try:
        state = _decode_state(root)
    except (OSError, ValueError):
        state = None

    if state is None:
        _, serial_file, _ = license_paths(root)
        if serial_file.is_file():
            serial_text = serial_file.read_text(encoding="utf-8", errors="replace").strip()
            if serial_text:
                ok, msg = activate_web_export(serial_text, root=root)
                if ok:
                    return True, msg
        return False, "Enterprise Web Export license is not activated."

    if state.get("product_id") != PRODUCT_ID:
        return False, "Invalid product license."
    features = state.get("features")
    if not isinstance(features, list) or REQUIRED_FEATURE not in features:
        return False, "Missing web-export feature permission."
    expires = state.get("expires_at")
    if expires is not None and _parse_iso(expires) < _utc_now():
        return False, "Enterprise Web Export license has expired."
    devices = state.get("devices")
    if not isinstance(devices, list) or hwid_tag() not in devices:
        return False, "Not activated on this PC."
    return True, f"Activated ({state.get('license_id', 'Enterprise')})"
