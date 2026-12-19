"""Unit and regression tests for locked_file_manager."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from locked_file_manager import (
    delete_file_safely,
    diagnose_locked_file,
    is_protected_system_path,
    list_vault_items,
    load_locked_file_history,
    purge_from_vault,
    quarantine_file,
    restore_from_vault,
    schedule_delete_on_reboot,
)
from locked_file_manager.safety import has_abnormal_filename


class LockedFileSafetyTests(unittest.TestCase):
    def test_blocks_system_paths_and_app_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / "app"
            app_dir.mkdir()
            app_file = app_dir / "triage_gui.py"
            app_file.write_text("x", encoding="utf-8")

            blocked_app, _ = is_protected_system_path(app_file, app_dir)
            self.assertTrue(blocked_app)

            win_dir = os.environ.get("SystemRoot", r"C:\Windows")
            sys_target = Path(win_dir) / "System32" / "cmd.exe"
            blocked_sys, _ = is_protected_system_path(sys_target, app_dir)
            self.assertTrue(blocked_sys)

            res = delete_file_safely(sys_target, app_dir=app_dir)
            self.assertEqual(res["status"], "blocked")

    def test_detects_abnormal_filenames(self) -> None:
        self.assertIn(
            "reserved_name:CON", has_abnormal_filename(Path("CON.txt"))
        )
        self.assertIn(
            "trailing_space_or_dot",
            has_abnormal_filename(Path("C:/temp/bad. ")),
        )
        long_p = Path("C:/" + ("a" * 260) + ".bin")
        self.assertIn("long_path_over_260", has_abnormal_filename(long_p))


class LockedFileActionsTests(unittest.TestCase):
    def test_readonly_requires_explicit_flag_then_deletes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "ro.bin"
            target.write_bytes(b"hello-readonly")
            hist = root / "hist.json"
            os.chmod(target, 0o444)

            try:
                res_fail = delete_file_safely(
                    target, clear_readonly=False, history_path=hist
                )
                self.assertEqual(res_fail["status"], "failed")
                self.assertTrue(target.exists())

                res_ok = delete_file_safely(
                    target, clear_readonly=True, history_path=hist
                )
                self.assertEqual(res_ok["status"], "deleted")
                self.assertFalse(target.exists())
                self.assertEqual(len(res_ok["sha256"]), 64)

                entries = load_locked_file_history(hist)
                self.assertEqual(entries[0]["status"], "deleted")
            finally:
                if target.exists():
                    os.chmod(target, 0o600)

    def test_quarantine_vault_is_non_executable_and_restorable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "suspect.exe"
            payload = b"MZ-test-payload"
            target.write_bytes(payload)
            q_dir = root / "quarantine"
            hist = root / "hist.json"

            res = quarantine_file(target, q_dir, history_path=hist)
            self.assertEqual(res["status"], "quarantined")
            self.assertFalse(target.exists())
            v_file = Path(res["quarantine_path"])
            self.assertTrue(v_file.is_file())
            self.assertTrue(v_file.name.endswith(".vault"))
            self.assertNotIn("suspect", v_file.name)
            self.assertNotIn(payload, v_file.read_bytes())

            items = list_vault_items(q_dir)
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["original_name"], "suspect.exe")

            target.write_bytes(b"existing")
            blocked = restore_from_vault(q_dir, res["vault_id"])
            self.assertEqual(blocked["status"], "target_exists")
            target.unlink()

            restored = restore_from_vault(
                q_dir, res["vault_id"], history_path=hist
            )
            self.assertEqual(restored["status"], "restored")
            self.assertEqual(target.read_bytes(), payload)
            self.assertEqual(list_vault_items(q_dir), [])

            res2 = quarantine_file(target, q_dir, history_path=hist)
            purged = purge_from_vault(
                q_dir, res2["vault_id"], history_path=hist
            )
            self.assertEqual(purged["status"], "purged")
            self.assertEqual(list_vault_items(q_dir), [])

    def test_partial_quarantine_keeps_copy_if_unlink_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "locked.bin"
            target.write_bytes(b"locked-data")
            q_dir = root / "quarantine"
            hist = root / "hist.json"

            with patch(
                "locked_file_manager.actions._unlink_with_retry",
                return_value="Sharing violation",
            ):
                res = quarantine_file(target, q_dir, history_path=hist)

            self.assertEqual(res["status"], "partial_quarantine")
            self.assertTrue(target.exists())
            self.assertTrue(Path(res["quarantine_path"]).is_file())

    def test_diagnose_and_reboot_schedule_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "stubborn.dll"
            target.write_bytes(b"stubborn")
            hist = root / "hist.json"

            diag = diagnose_locked_file(target)
            self.assertTrue(diag["exists"])
            self.assertEqual(len(diag["sha256"]), 64)

            fake_k32 = MagicMock()
            fake_k32.MoveFileExW.return_value = 1
            with patch(
                "locked_file_manager.actions.ctypes.WinDLL",
                return_value=fake_k32,
            ):
                res1 = schedule_delete_on_reboot(target, history_path=hist)
                res2 = schedule_delete_on_reboot(target, history_path=hist)

            self.assertEqual(res1["status"], "scheduled_reboot")
            self.assertEqual(res2["status"], "already_scheduled")

    def test_reboot_schedule_reports_access_denied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "admin_req.dll"
            target.write_bytes(b"admin")
            hist = root / "hist.json"

            fake_k32 = MagicMock()
            fake_k32.MoveFileExW.return_value = 0
            with (
                patch(
                    "locked_file_manager.actions.ctypes.WinDLL",
                    return_value=fake_k32,
                ),
                patch(
                    "locked_file_manager.actions.ctypes.get_last_error",
                    return_value=5,
                ),
            ):
                res = schedule_delete_on_reboot(target, history_path=hist)

            self.assertEqual(res["status"], "schedule_failed")
            self.assertIn("관리자 권한", res["detail"])


if __name__ == "__main__":
    unittest.main()
