import json
import hashlib
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from local_triage import (
    build_file_hash_history_entry,
    compare_hash_baseline,
    create_hash_baseline,
    load_hash_baseline,
    load_hash_check_history,
    normalize_hash,
    normalize_sha256,
    record_hash_check,
    render_html_report,
    render_markdown_report,
    verify_external_hash,
    verify_sha256_file,
)
from triage_gui import TriageApp


class HashIntegrityTests(unittest.TestCase):
    def test_folder_comparison_reports_modified_added_and_removed_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir) / "target"
            root.mkdir()
            (root / "keep.txt").write_text("same", encoding="utf-8")
            (root / "change.txt").write_text("before", encoding="utf-8")
            (root / "remove.txt").write_text("gone", encoding="utf-8")
            manifest_path = root.parent / "baseline.json"
            manifest_path.write_text(
                json.dumps(create_hash_baseline(root)), encoding="utf-8"
            )

            (root / "change.txt").write_text("after", encoding="utf-8")
            (root / "remove.txt").unlink()
            (root / "added.txt").write_text("new", encoding="utf-8")
            result = compare_hash_baseline(root, manifest_path)

            self.assertEqual(result["added"], ["added.txt"])
            self.assertEqual(result["removed"], ["remove.txt"])
            self.assertEqual([item["rel_path"] for item in result["modified"]], ["change.txt"])
            self.assertEqual(result["unchanged_count"], 1)
            self.assertEqual(result["unchanged_files"], ["keep.txt"])
            self.assertIn("mtime_ns", result["added_details"][0])
            self.assertIn("sha256", result["removed_details"][0])

    def test_single_file_comparison_does_not_depend_on_filename(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            original = root / "original.bin"
            renamed = root / "renamed.bin"
            original.write_bytes(b"file contents")
            baseline_path = root / "baseline.json"
            baseline_path.write_text(
                json.dumps(create_hash_baseline(original)), encoding="utf-8"
            )
            renamed.write_bytes(b"file contents")
            os.utime(renamed, ns=(1_700_000_000_000_000_000, 1_700_000_000_000_000_000))

            result = compare_hash_baseline(renamed, baseline_path)

            self.assertEqual(result["unchanged_count"], 0)
            self.assertEqual(result["added"], [])
            self.assertEqual(result["removed"], [])
            self.assertEqual(result["modified"][0]["change_type"], "metadata")
            self.assertEqual(
                result["modified"][0]["baseline_sha256"],
                result["modified"][0]["current_sha256"],
            )
            self.assertIn("mtime_ns", result["files"]["."])

    def test_hash_baseline_keeps_file_size_time_and_sha256_and_reads_v1(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "payload.dat"
            source.write_bytes(b"payload")
            baseline = create_hash_baseline(source)
            entry = baseline["files"]["."]

            self.assertEqual(entry["size_bytes"], 7)
            self.assertEqual(entry["mtime_ns"], source.stat().st_mtime_ns)
            self.assertEqual(entry["sha256"], hashlib.sha256(b"payload").hexdigest())
            self.assertEqual(entry["sha512"], hashlib.sha512(b"payload").hexdigest())
            self.assertEqual(baseline["algorithms"], ["SHA-256", "SHA-512"])
            self.assertEqual(baseline["version"], 4)

            baseline["version"] = 1
            entry.pop("mtime_ns")
            entry.pop("sha512")
            baseline.pop("algorithms")
            legacy_path = root / "baseline-v1.json"
            legacy_path.write_text(json.dumps(baseline), encoding="utf-8")
            self.assertEqual(load_hash_baseline(legacy_path)["version"], 1)
            self.assertEqual(compare_hash_baseline(source, legacy_path)["unchanged_count"], 1)

            baseline["version"] = 2
            entry["mtime_ns"] = source.stat().st_mtime_ns
            legacy_v2_path = root / "baseline-v2.json"
            legacy_v2_path.write_text(json.dumps(baseline), encoding="utf-8")
            self.assertEqual(load_hash_baseline(legacy_v2_path)["version"], 2)
            self.assertEqual(compare_hash_baseline(source, legacy_v2_path)["unchanged_count"], 1)

    def test_folder_filters_are_saved_and_reused_for_comparison(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir) / "target"
            root.mkdir()
            (root / ".gitignore").write_text("ignored.py\n", encoding="utf-8")
            for name in ("ignored.py", "included.py", "binary.exe", "data.json", "other.txt"):
                (root / name).write_bytes(b"content")
            baseline = create_hash_baseline(root, respect_gitignore=True, source_only=True)
            self.assertEqual(set(baseline["files"]), {"included.py", "data.json"})
            self.assertEqual(baseline["filters"]["gitignore_patterns"], ["ignored.py"])
            path = root.parent / "baseline.json"
            path.write_text(json.dumps(baseline), encoding="utf-8")

            (root / ".gitignore").write_text("included.py\n", encoding="utf-8")
            (root / "ignored.py").write_bytes(b"changed")
            (root / "added.py").write_bytes(b"new")
            result = compare_hash_baseline(root, path)
            self.assertEqual(result["added"], ["added.py"])
            self.assertEqual(result["removed"], [])
            self.assertEqual(result["modified"], [])
            self.assertEqual(result["unchanged_count"], 2)
            self.assertEqual(result["filters"], baseline["filters"])

            baseline["filters"]["allowed_extensions"] = "invalid"
            path.write_text(json.dumps(baseline), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "filters"):
                load_hash_baseline(path)

    def test_version_three_baseline_compares_without_filters(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir) / "target"
            root.mkdir()
            (root / "program.exe").write_bytes(b"content")
            baseline = create_hash_baseline(root)
            baseline["version"] = 3
            del baseline["filters"]
            path = root.parent / "old.json"
            path.write_text(json.dumps(baseline), encoding="utf-8")
            result = compare_hash_baseline(root, path)
            self.assertEqual(result["unchanged_files"], ["program.exe"])
            self.assertIsNone(result["filters"])

    def test_cancellation_between_hash_chunks(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "large.bin"
            source.write_bytes(b"a" * (1024 * 1024 + 1))
            cancelled = MagicMock()
            cancelled.is_set.side_effect = [False, True]
            with self.assertRaises(InterruptedError):
                create_hash_baseline(source, cancelled)

    def test_folder_baseline_ui_passes_selected_filters(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir) / "target"
            root.mkdir()
            app = MagicMock()
            app.respect_gitignore_var.get.return_value = True
            app.source_only_var.get.return_value = True
            with (
                patch("triage_gui.filedialog.asksaveasfilename", return_value=str(root.parent / "baseline.json")),
                patch("triage_gui.threading.Thread") as thread,
                patch("triage_gui.create_hash_baseline", wraps=create_hash_baseline) as create,
                patch("triage_gui.write_atomic_bytes"),
                patch("triage_gui.record_hash_check"),
            ):
                TriageApp._save_hash_baseline(app, root)
                thread.call_args.kwargs["target"]()
                create.assert_called_once()
                self.assertTrue(create.call_args.kwargs["respect_gitignore"])
                self.assertTrue(create.call_args.kwargs["source_only"])

    def test_legacy_comparison_ui_lists_only_compared_algorithm(self) -> None:
        app = MagicMock()
        report = {
            "algorithm": "SHA-256",
            "root": "old.bin",
            "baseline_file": "baseline.json",
            "scanned_count": 1,
            "modified": [],
            "added": [],
            "removed": [],
            "unchanged_count": 1,
            "unchanged_files": ["."],
        }
        TriageApp._render_hash_comparison(app, report)
        text = app._set_text.call_args_list[0].args[1]
        self.assertIn("SHA-256 일치", text)
        self.assertNotIn("SHA-512 일치", text)

    def test_external_hash_dialog_detects_algorithm_and_rejects_bad_input(self) -> None:
        app = TriageApp.__new__(TriageApp)
        app.root = MagicMock()
        app._start_external_hash_check = MagicMock()
        for size, algorithm in ((64, "SHA-256"), (128, "SHA-512")):
            with (
                self.subTest(algorithm=algorithm),
                patch("triage_gui.filedialog.askopenfilename", return_value="sample.bin"),
                patch("triage_gui.simpledialog.askstring", return_value=f"  {'A' * size}  sample.bin\n") as dialog,
            ):
                app.verify_external_hash()
                self.assertIn("SHA-512", dialog.call_args.args[0])
                app._start_external_hash_check.assert_called_with(
                    Path("sample.bin"), "a" * size, algorithm=algorithm
                )
        app._start_external_hash_check.reset_mock()
        with (
            patch("triage_gui.filedialog.askopenfilename", return_value="sample.bin"),
            patch("triage_gui.simpledialog.askstring", return_value="not-a-hash"),
            patch("triage_gui.messagebox.showerror") as error,
        ):
            app.verify_external_hash()
            error.assert_called_once()
            app._start_external_hash_check.assert_not_called()

    def test_loader_accepts_wrapped_report_and_rejects_traversal_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "source.txt"
            source.write_text("contents", encoding="utf-8")
            manifest = create_hash_baseline(source)
            wrapped_path = root / "wrapped.json"
            wrapped_path.write_text(json.dumps({"report": manifest}), encoding="utf-8")

            self.assertEqual(load_hash_baseline(wrapped_path)["target_type"], "file")

            manifest["files"] = {"../outside.txt": manifest["files"]["."]}
            malformed_path = root / "malformed.json"
            malformed_path.write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Invalid hash baseline entry"):
                load_hash_baseline(malformed_path)

    def test_hashing_can_be_cancelled_and_rejects_target_type_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "source.txt"
            source.write_text("contents", encoding="utf-8")
            baseline_path = root / "baseline.json"
            baseline_path.write_text(
                json.dumps(create_hash_baseline(source)), encoding="utf-8"
            )

            cancelled = threading.Event()
            cancelled.set()
            with self.assertRaises(InterruptedError):
                create_hash_baseline(source, cancelled)
            with self.assertRaisesRegex(ValueError, "Target type mismatch"):
                compare_hash_baseline(root, baseline_path)

    def test_integrity_reports_render_hash_data(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "source.txt"
            source.write_text("before", encoding="utf-8")
            baseline_path = root / "baseline.json"
            baseline = create_hash_baseline(source)
            baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
            source.write_text("after", encoding="utf-8")
            report = compare_hash_baseline(source, baseline_path)

            markdown = render_markdown_report(report)
            html = render_html_report(report)

            self.assertIn("| Modified | `source.txt` |", markdown)
            self.assertIn("Modified (mtime_ns)", markdown)
            self.assertIn(report["modified"][0]["current_sha256"], markdown)
            self.assertIn(report["modified"][0]["current_sha512"], markdown)
            self.assertNotEqual(
                report["modified"][0]["baseline_sha512"],
                report["modified"][0]["current_sha512"],
            )
            self.assertIn("SHA-256 + SHA-512 File Integrity", html)
            self.assertIn(report["modified"][0]["current_sha256"], html)

    def test_external_hash_verification_and_history_recheck_data(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            source = root / "download.bin"
            source.write_bytes(b"downloaded content")
            correct_hash = create_hash_baseline(source)["files"]["."]["sha256"]
            wrong_hash = "0" * 64

            self.assertTrue(verify_sha256_file(source, f"{correct_hash}  download.bin")["matches"])
            self.assertFalse(verify_sha256_file(source, wrong_hash)["matches"])
            self.assertEqual(normalize_sha256(f"SHA256 (download.bin) = {correct_hash}"), correct_hash)
            sha512 = hashlib.sha512(b"downloaded content").hexdigest()
            self.assertEqual(normalize_hash(sha512), ("SHA-512", sha512))
            sha512_result = verify_external_hash(source, sha512)
            self.assertTrue(sha512_result["matches"])
            self.assertEqual(sha512_result["sha256"], correct_hash)
            self.assertEqual(sha512_result["sha512"], sha512)
            self.assertFalse(verify_external_hash(source, "0" * 128)["matches"])
            with self.assertRaisesRegex(ValueError, "exactly one"):
                normalize_sha256(f"{correct_hash} {wrong_hash}")

            history_path = root / "history.json"
            record_hash_check({
                "operation": "external_hash",
                "target_path": str(source),
                "expected_hash": correct_hash,
                "matches": True,
            }, history_path)
            history = load_hash_check_history(history_path)

            self.assertEqual(len(history), 1)
            self.assertEqual(history[0]["expected_hash"], correct_hash)
            self.assertIn("recorded_at", history[0])

    def test_file_history_entry_requires_a_valid_sha256(self) -> None:
        digest = hashlib.sha256(b"payload").hexdigest()
        report = {
            "file": "sample.bin",
            "sha256": "",
            "sha512": "",
            "size_bytes": 7,
            "mtime_ns": 123,
        }

        self.assertIsNone(build_file_hash_history_entry(report, "file_triage", {}))

        report["sha256"] = digest
        report["sha512"] = hashlib.sha512(b"payload").hexdigest()
        entry = build_file_hash_history_entry(report, "file_triage", {"status": "ok"})

        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertEqual(entry["algorithm"], "SHA-256 + SHA-512")
        self.assertEqual(entry["snapshot"]["files"]["."]["sha256"], digest)
        self.assertEqual(
            entry["snapshot"]["files"]["."]["sha512"],
            hashlib.sha512(b"payload").hexdigest(),
        )
        self.assertEqual(entry["result"], {"status": "ok"})

    def test_format_comparison_lists_all_paths_without_truncation(self) -> None:
        from hash_integrity.render import format_comparison

        unchanged = [f"dir/file_{i:03d}.txt" for i in range(150)]
        text = format_comparison({
            "root": "C:/sample",
            "baseline_file": "baseline.json",
            "algorithm": "SHA-256",
            "comparison_mode": "full",
            "scanned_count": 150,
            "unchanged_count": 150,
            "modified": [],
            "added": [],
            "removed": [],
            "unchanged_files": unchanged,
            "reused_files": [],
        })
        self.assertIn("dir/file_149.txt", text)
        self.assertNotIn("... 외", text)


if __name__ == "__main__":
    unittest.main()
