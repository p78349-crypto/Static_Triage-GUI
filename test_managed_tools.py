import hashlib
import io
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import local_triage
import setup_tools


class ManagedToolDefaultsTests(unittest.TestCase):
    def test_discovers_managed_tools_and_rules_without_external_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            expected = {}
            for name, executable in (
                ("capa", "capa.exe"),
                ("floss", "floss.exe"),
                ("yara", "yara64.exe"),
            ):
                path = root / "managed_tools" / name / executable
                path.parent.mkdir(parents=True)
                path.write_bytes(b"test")
                expected[name] = str(path.resolve())
            rules = root / "managed_tools" / "yara-rules"
            rules.mkdir()
            (rules / "APT_APT1.yar").write_text("rule x {condition:true}")
            with (
                patch.object(local_triage, "_BASE_DIR", root),
                patch("local_triage.shutil.which", return_value=None),
                patch.dict("os.environ", {}, clear=True),
            ):
                self.assertEqual(
                    local_triage.discover_tool_executables(), expected
                )
                self.assertEqual(
                    local_triage.default_yara_rules_path(), str(rules)
                )

    def test_explicit_executable_and_missing_rules_are_preserved(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            custom = root / "custom.exe"
            custom.write_bytes(b"custom")
            with patch.object(local_triage, "_BASE_DIR", root):
                result = local_triage._resolve_tool_executable(
                    "capa", str(custom)
                )
                self.assertEqual(result, custom.resolve())
                self.assertEqual(local_triage.default_yara_rules_path(), "")
                self.assertIsNone(
                    local_triage._resolve_tool_executable(
                        "capa", str(root / "missing.exe")
                    )
                )

    def test_default_rules_are_used_only_when_no_path_is_given(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rules = root / "managed_tools" / "yara-rules"
            rules.mkdir(parents=True)
            rule = rules / "APT_APT1.yar"
            rule.write_text("rule x {condition:true}")
            executable = root / "yara64.exe"
            target = root / "sample"
            with (
                patch.object(local_triage, "_BASE_DIR", root),
                patch.object(
                    local_triage, "_resolve_tool_executable",
                    return_value=executable,
                ),
                patch.object(
                    local_triage, "_tool_version", return_value=("4", "")
                ),
                patch("local_triage.subprocess.run") as run,
            ):
                run.return_value = subprocess.CompletedProcess([], 0, "", "")
                result = local_triage._run_extension_tool(
                    "yara", target, "", ""
                )
                self.assertEqual(result["status"], "ok")
                self.assertEqual(result["rule_files"], [str(rule.resolve())])
                missing = local_triage._run_extension_tool(
                    "yara", target, "", str(root / "missing")
                )
                self.assertEqual(missing["status"], "not_configured")


class InstallerSafetyTests(unittest.TestCase):
    def test_existing_unverified_tool_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            existing = root / "capa"
            existing.mkdir()
            executable = existing / "capa.exe"
            executable.write_bytes(b"user data")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                setup_tools.install_binary(root, "capa")
            self.assertEqual(executable.read_bytes(), b"user data")

    def test_failed_download_does_not_publish_partial_install(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with patch.object(
                setup_tools, "download", side_effect=OSError("network")
            ):
                with self.assertRaisesRegex(OSError, "network"):
                    setup_tools.install_binary(root, "capa")
            self.assertFalse((root / "capa").exists())
            self.assertEqual(list(root.iterdir()), [])

    def test_download_hash_failure_does_not_publish(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with patch(
                "setup_tools.urllib.request.urlopen",
                return_value=io.BytesIO(b"corrupted"),
            ):
                with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                    setup_tools.install_binary(root, "capa")
            self.assertEqual(list(root.iterdir()), [])

    def test_install_then_retry_reuses_verified_executable(self):
        payload = b"executable bytes"
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("capa.exe", payload)
        package = buffer.getvalue()
        tool = (
            "https://example.invalid",
            hashlib.sha256(package).hexdigest(),
            "capa.exe",
            hashlib.sha256(payload).hexdigest(),
        )
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with (
                patch.dict(setup_tools.TOOLS, {"capa": tool}),
                patch(
                    "setup_tools.urllib.request.urlopen",
                    return_value=io.BytesIO(package),
                ) as request,
                patch("setup_tools.subprocess.run") as run,
            ):
                run.return_value.returncode = 0
                first = setup_tools.install_binary(root, "capa")
                self.assertEqual(first.read_bytes(), payload)
                self.assertEqual(
                    setup_tools.install_binary(root, "capa"), first
                )
                request.assert_called_once()

    def test_existing_verified_tool_is_reused(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = root / "capa"
            folder.mkdir()
            executable = folder / "capa.exe"
            executable.write_bytes(b"verified")
            digest = hashlib.sha256(b"verified").hexdigest()
            tool = ("https://example.invalid", "0", "capa.exe", digest)
            with (
                patch.dict(setup_tools.TOOLS, {"capa": tool}),
                patch("setup_tools.subprocess.run") as run,
                patch.object(setup_tools, "download") as download,
            ):
                run.return_value.returncode = 0
                self.assertEqual(
                    setup_tools.install_binary(root, "capa"), executable
                )
                download.assert_not_called()


if __name__ == "__main__":
    unittest.main()
