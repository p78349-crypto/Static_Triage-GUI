import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from local_triage import (
    _hash_file_digests,
    compare_hash_baseline,
    create_hash_baseline,
    render_html_report,
    render_markdown_report,
)
from triage_gui import TriageApp


class FastHashTests(unittest.TestCase):
    def test_rehashes_changes_and_marks_reused_files(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / "target"
            root.mkdir()
            (root / ".gitignore").write_text(
                "ignored.txt\n", encoding="utf-8"
            )
            for name in (
                "keep.txt", "change.txt", "remove.txt", "ignored.txt"
            ):
                (root / name).write_text("original", encoding="utf-8")
            baseline_path = root.parent / "baseline.json"
            baseline_path.write_text(
                json.dumps(create_hash_baseline(root, respect_gitignore=True)),
                encoding="utf-8",
            )
            (root / "change.txt").write_text("changed size", encoding="utf-8")
            (root / "remove.txt").unlink()
            (root / "added.txt").write_text("new", encoding="utf-8")
            (root / "ignored.txt").write_text(
                "ignored change", encoding="utf-8"
            )
            with patch(
                "local_triage._hash_file_digests",
                wraps=_hash_file_digests,
            ) as hashes:
                report = compare_hash_baseline(root, baseline_path, fast=True)
            self.assertEqual(
                {call.args[0].name for call in hashes.call_args_list},
                {"change.txt", "added.txt"},
            )
            self.assertEqual(report["reused_files"], [".gitignore", "keep.txt"])
            self.assertEqual(report["reused_count"], 2)
            self.assertEqual(report["hashed_count"], 2)
            self.assertEqual(report["unchanged_count"], 0)
            self.assertEqual(report["added"], ["added.txt"])
            self.assertEqual(report["removed"], ["remove.txt"])
            self.assertEqual(report["modified"][0]["rel_path"], "change.txt")
            self.assertEqual(
                report["files"]["keep.txt"]["hash_source"], "baseline"
            )
            self.assertEqual(
                report["files"]["change.txt"]["hash_source"], "computed"
            )
            markdown = render_markdown_report(report)
            html = render_html_report(report)
            self.assertIn("not a full integrity verification", markdown)
            self.assertIn("Baseline hashes reused; not rehashed", markdown)
            self.assertIn("not a full integrity verification", html)
            app = MagicMock()
            TriageApp._render_hash_comparison(app, report)
            text = app._set_text.call_args_list[0].args[1]
            self.assertIn("내용 미검증", text)
            self.assertNotIn("모든 파일이 저장된 기준과 일치합니다", text)

    def test_spoofed_metadata_needs_full_comparison(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "file.bin"
            target.write_bytes(b"aaaa")
            baseline = create_hash_baseline(target)
            path = target.parent / "baseline.json"
            path.write_text(json.dumps(baseline), encoding="utf-8")
            before = target.stat()
            target.write_bytes(b"bbbb")
            os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns))
            fast = compare_hash_baseline(target, path, fast=True)
            full = compare_hash_baseline(target, path)
            self.assertEqual(fast["reused_files"], ["."])
            self.assertEqual(fast["unchanged_count"], 0)
            self.assertFalse(fast["modified"])
            self.assertEqual(full["modified"][0]["change_type"], "content")
            self.assertIn("not rehashed", fast["verification_warning"])
            app = MagicMock()
            TriageApp._render_hash_comparison(app, fast)
            text = app._set_text.call_args_list[0].args[1]
            self.assertIn("내용은 검증되지 않았습니다", text)
            self.assertNotIn("모든 파일이 저장된 기준과 일치합니다", text)
            self.assertNotIn(
                "All files match the saved baseline",
                render_markdown_report(fast),
            )

    def test_legacy_rehash_other_path_and_cancellation(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            target = root / "file.bin"
            target.write_bytes(b"data")
            baseline = create_hash_baseline(target)
            baseline["version"] = 1
            baseline["files"]["."].pop("mtime_ns")
            baseline["files"]["."].pop("sha512")
            baseline.pop("algorithms")
            path = root / "baseline.json"
            path.write_text(json.dumps(baseline), encoding="utf-8")
            report = compare_hash_baseline(target, path, fast=True)
            self.assertEqual(report["hashed_count"], 1)
            self.assertEqual(report["reused_count"], 0)
            self.assertEqual(report["unchanged_count"], 1)
            other = root / "other.bin"
            other.write_bytes(b"data")
            with self.assertRaisesRegex(ValueError, "original baseline target"):
                compare_hash_baseline(other, path, fast=True)
            cancelled = threading.Event()
            cancelled.set()
            with self.assertRaises(InterruptedError):
                compare_hash_baseline(target, path, cancelled, fast=True)

    def test_ui_requires_warning_confirmation(self) -> None:
        app = MagicMock()
        app._t.side_effect = lambda key: key
        with (
            patch("triage_gui.messagebox.askyesno", return_value=False),
            patch("triage_gui.filedialog.askopenfilename") as choose,
        ):
            TriageApp.compare_hash_baseline(app, fast=True)
            choose.assert_not_called()
        with (
            patch("triage_gui.messagebox.askyesno", return_value=True),
            patch(
                "triage_gui.filedialog.askopenfilename",
                side_effect=["baseline.json", "target.bin"],
            ),
            patch(
                "triage_gui.load_hash_baseline",
                return_value={"target_type": "file"},
            ),
        ):
            TriageApp.compare_hash_baseline(app, fast=True)
        app._start_hash_baseline_comparison.assert_called_once_with(
            Path("target.bin"), Path("baseline.json"), fast=True
        )


if __name__ == "__main__":
    unittest.main()
