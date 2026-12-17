"""Tests for Enterprise-only HTML/Web report export licensing."""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from web_export_license import (
    PREFIX,
    PRODUCT_ID,
    REQUIRED_FEATURE,
    activate_web_export,
    is_web_export_licensed,
)


def _b32(data: bytes) -> str:
    return base64.b32encode(data).decode("ascii").rstrip("=")


def _make_serial(
    private_key: Ed25519PrivateKey,
    *,
    product_id: str = PRODUCT_ID,
    features: list[str] | None = None,
    expires_at: str | None = None,
    license_id: str = "ENT-0001",
    activation_limit: int = 3,
) -> str:
    pub = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    key_id = "ISSUER-" + hashlib.sha256(pub).hexdigest()[:12].upper()
    payload = {
        "v": 1,
        "license_id": license_id,
        "product_id": product_id,
        "revision": 1,
        "valid_from": (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(),
        "expires_at": expires_at,
        "features": features if features is not None else [REQUIRED_FEATURE],
        "activation_limit": activation_limit,
        "key_id": key_id,
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sig = private_key.sign(raw)
    return f"{PREFIX}.{_b32(raw)}.{_b32(sig)}"


class WebExportLicenseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.priv = Ed25519PrivateKey.generate()
        pub_pem = self.priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        key_dir = self.root / "license_keys"
        key_dir.mkdir(parents=True, exist_ok=True)
        (key_dir / "issuer-public.pem").write_bytes(pub_pem)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_unlicensed_by_default(self) -> None:
        ok, _ = is_web_export_licensed(root=self.root)
        self.assertFalse(ok)

    def test_rejects_wrong_product_or_missing_feature(self) -> None:
        wrong_prod = _make_serial(self.priv, product_id="PHD", features=["7-app-suite"])
        ok1, _ = activate_web_export(wrong_prod, root=self.root)
        self.assertFalse(ok1)

        no_feat = _make_serial(self.priv, features=["other"])
        ok2, _ = activate_web_export(no_feat, root=self.root)
        self.assertFalse(ok2)

    def test_rejects_expired_serial(self) -> None:
        past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        expired = _make_serial(self.priv, expires_at=past)
        ok, _ = activate_web_export(expired, root=self.root)
        self.assertFalse(ok)

    def test_valid_serial_activates_and_auto_activates_from_file(self) -> None:
        serial = _make_serial(self.priv)
        ok, _ = activate_web_export(serial, root=self.root)
        self.assertTrue(ok)
        ok_check, msg = is_web_export_licensed(root=self.root)
        self.assertTrue(ok_check, msg)

        # Fresh folder with licenses/web-export.serial auto-activates
        fresh = self.root / "fresh"
        (fresh / "license_keys").mkdir(parents=True, exist_ok=True)
        (fresh / "license_keys" / "issuer-public.pem").write_bytes(
            (self.root / "license_keys" / "issuer-public.pem").read_bytes()
        )
        (fresh / "licenses").mkdir(parents=True, exist_ok=True)
        (fresh / "licenses" / "web-export.serial").write_text(serial, encoding="utf-8")
        ok_auto, _ = is_web_export_licensed(root=fresh)
        self.assertTrue(ok_auto)


if __name__ == "__main__":
    unittest.main()
