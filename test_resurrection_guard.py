"""Unit and regression tests for persistence tracing and resurrection watch."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from locked_file_manager import (
    check_resurrections,
    detect_cloud_sync_path,
    find_duplicate_hashes,
    load_watch_list,
    register_watch_target,
    remove_watch_target,
    trace_persistence_references,
)


class PersistenceTraceTests(unittest.TestCase):
    def test_detects_cloud_sync_paths(self) -> None:
        self.assertIsNotNone(
            detect_cloud_sync_path(Path(r"C:\Users\u\OneDrive\bad.exe"))
        )
        self.assertIsNone(
            detect_cloud_sync_path(Path(r"C:\Users\u\Downloads\bad.exe"))
        )

    def test_traces_schtasks_and_reports_partial_on_error(self) -> None:
        target = Path(r"C:\Users\u\Downloads\stubborn_dropper.exe")
        csv_out = (
            '"TaskName","Task To Run"\n'
            '"\\Updater",'
            '"C:\\Users\\u\\Downloads\\stubborn_dropper.exe /silent"\n'
        )
        fake_proc = MagicMock(returncode=0, stdout=csv_out, stderr="")
        with (
            patch(
                "locked_file_manager.persistence._scan_registry_run_keys",
                return_value=([], ["HKLM\\...\\Run: Access denied"]),
            ),
            patch(
                "locked_file_manager.persistence._scan_registry_services",
                return_value=([], []),
            ),
            patch(
                "locked_file_manager.persistence._scan_startup_folders",
                return_value=([], []),
            ),
            patch(
                "locked_file_manager.persistence.subprocess.run",
                return_value=fake_proc,
            ),
        ):
            res = trace_persistence_references(target, sha256="abc")

        self.assertEqual(res["scan_status"], "partial")
        self.assertEqual(len(res["errors"]), 1)
        self.assertEqual(res["clues"][0]["source"], "scheduled_task")
        self.assertIn("Updater", res["clues"][0]["location"])


class ResurrectionWatchTests(unittest.TestCase):
    def test_watch_idempotency_and_reappearance_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            watch_db = root / "watch.json"
            target = root / "dropper.exe"
            payload = b"evil-payload-v1"
            digest = hashlib.sha256(payload).hexdigest()

            register_watch_target(
                str(target), digest, reason="deleted", path=watch_db
            )
            register_watch_target(
                str(target), digest, reason="deleted", path=watch_db
            )
            self.assertEqual(len(load_watch_list(watch_db)), 1)

            res_clean = check_resurrections(watch_db)
            self.assertEqual(res_clean["resurrected"], [])

            target.write_bytes(payload)
            res_hit = check_resurrections(watch_db)
            self.assertEqual(len(res_hit["resurrected"]), 1)
            self.assertTrue(res_hit["resurrected"][0]["same_hash"])
            self.assertEqual(
                load_watch_list(watch_db)[0]["resurrection_count"], 1
            )

            self.assertTrue(remove_watch_target(str(target), watch_db))
            self.assertEqual(load_watch_list(watch_db), [])

    def test_find_duplicate_hashes_across_subdirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sub = root / "backup"
            sub.mkdir()
            payload = b"duplicate-malware-bytes"
            digest = hashlib.sha256(payload).hexdigest()
            (root / "a.bin").write_bytes(payload)
            (sub / "b.bin").write_bytes(payload)
            (sub / "other.bin").write_bytes(b"safe")

            res = find_duplicate_hashes(digest, root)
            self.assertEqual(res["scanned_count"], 3)
            self.assertEqual(len(res["matches"]), 2)
            self.assertEqual(res["errors"], [])


if __name__ == "__main__":
    unittest.main()
