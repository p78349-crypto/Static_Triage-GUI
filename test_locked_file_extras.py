"""Unit tests for VT lookup, vault expiry, bg watcher, and report export."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from locked_file_manager import (
    ResurrectionBgWatcher,
    build_virustotal_url,
    export_incident_report,
    find_expired_vault_items,
    purge_expired_vault_items,
    quarantine_file,
    register_watch_target,
)
from locked_file_manager.safety import get_app_root
from locked_file_manager.vault import list_vault_items


class LockedFileExtrasTests(unittest.TestCase):
    def test_virustotal_url_validates_sha256(self) -> None:
        digest = "a" * 64
        self.assertEqual(
            build_virustotal_url(digest),
            f"https://www.virustotal.com/gui/file/{digest}",
        )
        with self.assertRaises(ValueError):
            build_virustotal_url("not-a-hash")

    def test_vault_expiry_detects_and_purges_old_items_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            q_dir = root / "vault"
            hist = root / "hist.json"
            f_old = root / "old.bin"
            f_new = root / "new.bin"
            f_old.write_bytes(b"old-data")
            f_new.write_bytes(b"new-data")

            r1 = quarantine_file(f_old, q_dir, history_path=hist)
            r2 = quarantine_file(f_new, q_dir, history_path=hist)

            idx_path = q_dir / "vault_index.json"
            items = json.loads(idx_path.read_text(encoding="utf-8"))
            for it in items:
                if it["vault_id"] == r1["vault_id"]:
                    it["quarantined_at"] = "2020-01-01 00:00:00"
            idx_path.write_text(json.dumps(items), encoding="utf-8")

            expired = find_expired_vault_items(
                list_vault_items(q_dir), max_age_days=30
            )
            self.assertEqual(len(expired), 1)
            self.assertEqual(expired[0]["vault_id"], r1["vault_id"])

            res = purge_expired_vault_items(
                q_dir, max_age_days=30, history_path=hist
            )
            self.assertEqual(res["purged_count"], 1)
            remaining = list_vault_items(q_dir)
            self.assertEqual(len(remaining), 1)
            self.assertEqual(remaining[0]["vault_id"], r2["vault_id"])

    def test_export_incident_report_txt_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            diag = {
                "path": "C:\\bad.exe",
                "sha256": "b" * 64,
                "causes": ["lock"],
            }
            trace = {"scan_status": "complete", "clues": [], "errors": []}
            hist = [
                {
                    "timestamp": "2026-12-19 19:00:00",
                    "action": "delete",
                    "status": "failed",
                    "path": "C:\\bad.exe",
                }
            ]

            txt_p = export_incident_report(
                root / "rep.txt", diag, trace, hist, ai_summary="참고 요약"
            )
            json_p = export_incident_report(
                root / "rep.json", diag, trace, hist
            )
            self.assertIn("참고 요약", txt_p.read_text(encoding="utf-8"))
            parsed = json.loads(json_p.read_text(encoding="utf-8"))
            self.assertEqual(parsed["diagnosis"]["sha256"], "b" * 64)

    def test_bg_watcher_alerts_once_per_reappearance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            watch_db = root / "watch.json"
            target = root / "resurrect.exe"
            register_watch_target(str(target), "c" * 64, path=watch_db)

            target.write_bytes(b"reappeared")
            fake_root = MagicMock()
            alerts: list[list[dict]] = []
            watcher = ResurrectionBgWatcher(
                fake_root,
                on_resurrected=alerts.append,
                watch_path=watch_db,
            )
            watcher._tick()
            watcher._tick()
            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0][0]["path"], str(target.resolve()))

    def test_get_app_root_respects_frozen_executable(self) -> None:
        import sys

        with (
            patch.object(sys, "frozen", True, create=True),
            patch.object(
                sys, "executable", r"C:\PortableApp\Static_Triage-GUI.exe"
            ),
        ):
            self.assertEqual(get_app_root(), Path(r"C:\PortableApp"))

    def test_dialog_module_imports_cleanly(self) -> None:
        from locked_file_manager.dialog import open_locked_file_dialog
        from locked_file_manager.formatters import format_diag_text

        self.assertTrue(callable(open_locked_file_dialog))
        txt = format_diag_text({"zone_info": {"ZoneId": "3"}})
        self.assertIn("인터넷 / 외부 다운로드 영역", txt)


if __name__ == "__main__":
    unittest.main()
