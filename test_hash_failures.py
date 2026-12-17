import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import MagicMock, patch

from hash_integrity.history import history_lock
from local_triage import (
    load_hash_check_history,
    record_hash_check,
    write_atomic_bytes,
)
from triage_gui import TriageApp


class HashFailureTests(unittest.TestCase):
    def make_app(self) -> TriageApp:
        app = TriageApp.__new__(TriageApp)
        app.root = MagicMock()
        app.status_var = MagicMock()
        app.btn_clear = MagicMock()
        app.btn_save = MagicMock()
        app.btn_actions = MagicMock()
        app._busy = False
        app._closing_after_hash = False
        app._set_busy = MagicMock()
        app._render_hash_comparison = MagicMock()
        app._finish_hash_cancelled = MagicMock()
        app._on_error = MagicMock()
        return app

    @staticmethod
    def result() -> dict:
        return {
            "algorithm": "SHA-256",
            "modified": [],
            "added": [],
            "removed": [],
            "unchanged_count": 1,
        }

    def test_old_completion_does_not_replace_current_result(self) -> None:
        app = self.make_app()
        with (
            patch("triage_gui.threading.Thread") as thread,
            patch(
                "triage_gui.compare_hash_baseline",
                return_value=self.result(),
            ),
            patch("triage_gui.record_hash_check"),
        ):
            app._start_hash_baseline_comparison(
                Path("sample"), Path("baseline")
            )
            thread.call_args.kwargs["target"]()
            callback = app.root.after.call_args.args[1]
            app._cancel_event = threading.Event()
            callback()
        app._render_hash_comparison.assert_not_called()
        app._on_error.assert_not_called()

    def test_cancel_before_history_commit_does_not_record_success(self) -> None:
        app = self.make_app()

        def finish_after_cancel(*args, **kwargs):
            args[2].set()
            return self.result()

        with (
            patch("triage_gui.threading.Thread") as thread,
            patch(
                "triage_gui.compare_hash_baseline",
                side_effect=finish_after_cancel,
            ),
            patch("triage_gui.record_hash_check") as record,
        ):
            app._start_hash_baseline_comparison(
                Path("sample"), Path("baseline")
            )
            thread.call_args.kwargs["target"]()
            app.root.after.call_args.args[1]()
        record.assert_not_called()
        app._finish_hash_cancelled.assert_called_once()

    def test_repeated_history_request_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "history.json"
            entry = {
                "operation": "baseline_compare",
                "operation_id": "request-1",
                "result": {"added": 1},
            }
            record_hash_check(entry, path)
            record_hash_check(entry, path)
            self.assertEqual(len(load_hash_check_history(path)), 1)
            changed = {**entry, "result": {"added": 2}}
            with self.assertRaisesRegex(ValueError, "operation_id"):
                record_hash_check(changed, path)
            self.assertEqual(len(load_hash_check_history(path)), 1)

    def test_worker_exit_reports_error_and_releases_controls(self) -> None:
        app = self.make_app()
        with (
            patch("triage_gui.threading.Thread") as thread,
            patch(
                "triage_gui.compare_hash_baseline",
                side_effect=SystemExit("worker stopped"),
            ),
            patch("triage_gui.record_hash_check"),
        ):
            app._start_hash_baseline_comparison(
                Path("sample"), Path("baseline")
            )
            thread.call_args.kwargs["target"]()
            app.root.after.call_args.args[1]()
        app._on_error.assert_called_once()
        app.btn_clear.set_enabled.assert_called_with(True)
        app.btn_save.set_enabled.assert_called_with(True)

    def test_history_failure_reports_recovery_id(self) -> None:
        app = self.make_app()
        with (
            patch("triage_gui.threading.Thread") as thread,
            patch(
                "triage_gui.compare_hash_baseline",
                return_value=self.result(),
            ),
            patch(
                "triage_gui.record_hash_check",
                side_effect=OSError("disk full"),
            ) as record,
        ):
            app._start_hash_baseline_comparison(
                Path("sample"), Path("baseline")
            )
            thread.call_args.kwargs["target"]()
            app.root.after.call_args.args[1]()
        operation_id = record.call_args.args[0]["operation_id"]
        self.assertIn(operation_id, app._on_error.call_args.args[0])
        self.assertIn("disk full", app._on_error.call_args.args[0])
        app._render_hash_comparison.assert_not_called()

    def test_cancel_during_history_commit_reports_saved_result(self) -> None:
        app = self.make_app()

        def finish_after_cancel(entry, *, cancel_event=None):
            app._cancel_event.set()

        with (
            patch("triage_gui.threading.Thread") as thread,
            patch(
                "triage_gui.compare_hash_baseline",
                return_value=self.result(),
            ),
            patch(
                "triage_gui.record_hash_check",
                side_effect=finish_after_cancel,
            ),
        ):
            app._start_hash_baseline_comparison(
                Path("sample"), Path("baseline")
            )
            thread.call_args.kwargs["target"]()
            app.root.after.call_args.args[1]()
        app._render_hash_comparison.assert_called_once()
        self.assertIn("결과가 기록되었습니다", app.status_var.set.call_args.args[0])
        app._finish_hash_cancelled.assert_not_called()

    def test_history_commit_failure_preserves_previous_data(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "history.json"
            original = {"operation": "original"}
            record_hash_check(original, path)
            before = path.read_bytes()
            with patch(
                "local_triage.write_atomic_bytes",
                side_effect=OSError("disk full"),
            ):
                with self.assertRaisesRegex(OSError, "disk full"):
                    record_hash_check({"operation": "new"}, path)
            self.assertEqual(path.read_bytes(), before)

    def test_retry_after_commit_response_loss_does_not_duplicate(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "history.json"
            entry = {"operation": "compare", "operation_id": "job-1"}

            def commit_then_fail(target, payload):
                write_atomic_bytes(target, payload)
                raise OSError("response lost")

            with patch(
                "local_triage.write_atomic_bytes",
                side_effect=commit_then_fail,
            ):
                with self.assertRaisesRegex(OSError, "response lost"):
                    record_hash_check(entry, path)
            record_hash_check(entry, path)
            self.assertEqual(len(load_hash_check_history(path)), 1)

    def test_concurrent_history_requests_do_not_lose_updates(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "history.json"

            def write_entry(index):
                record_hash_check(
                    {"operation": "compare", "operation_id": str(index)},
                    path,
                )

            with ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(write_entry, range(8)))
            ids = {
                item["operation_id"] for item in load_hash_check_history(path)
            }
            self.assertEqual(ids, {str(index) for index in range(8)})

    def test_cancellation_while_waiting_does_not_commit_history(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "history.json"
            cancelled = threading.Event()
            started = threading.Event()
            errors = []

            def write_entry():
                started.set()
                try:
                    record_hash_check(
                        {"operation": "compare", "operation_id": "job"},
                        path,
                        cancel_event=cancelled,
                    )
                except InterruptedError as exc:
                    errors.append(exc)

            with history_lock(path):
                worker = threading.Thread(target=write_entry)
                worker.start()
                self.assertTrue(started.wait(timeout=5))
                cancelled.set()
            worker.join(timeout=15)
            self.assertFalse(worker.is_alive())
            self.assertEqual(len(errors), 1)
            self.assertFalse(path.exists())

    def test_history_lock_rejects_symbolic_links(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "history.json"
            with patch.object(Path, "is_symlink", return_value=True):
                with self.assertRaisesRegex(OSError, "must not be a link"):
                    with history_lock(path):
                        self.fail("A link must not be locked.")

    def test_clear_cannot_discard_active_comparison_context(self) -> None:
        app = self.make_app()
        app._last_report = {"kind": "previous"}
        app._cancel_event = threading.Event()
        app._active_hash_comparison = app._cancel_event
        with patch("triage_gui.messagebox.showinfo") as info:
            app.clear_results()
        info.assert_called_once()
        self.assertEqual(app._last_report, {"kind": "previous"})

    def test_history_cannot_replace_active_comparison(self) -> None:
        app = self.make_app()
        app._cancel_event = threading.Event()
        app._active_hash_comparison = app._cancel_event
        app._restore_report_view = MagicMock()
        with patch("triage_gui.messagebox.showinfo") as info:
            app._load_history_entry({"report": {"file": "older"}})
        info.assert_called_once()
        app._restore_report_view.assert_not_called()

    def test_close_cancels_then_waits_for_worker(self) -> None:
        app = self.make_app()
        app._cancel_event = threading.Event()
        app._active_hash_comparison = app._cancel_event
        with patch("triage_gui.messagebox.askyesno", return_value=True):
            app._on_close()
        self.assertTrue(app._cancel_event.is_set())
        self.assertTrue(app._closing_after_hash)
        app.root.destroy.assert_not_called()
        app._finish_hash_baseline_comparison(
            app._cancel_event, cancelled=True
        )
        app.root.destroy.assert_called_once()

if __name__ == "__main__":
    unittest.main()
