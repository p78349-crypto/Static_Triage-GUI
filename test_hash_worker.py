import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from local_triage import (
    load_hash_check_history,
    record_hash_check,
    write_atomic_bytes,
)
from triage_gui import TriageApp


class HashWorkerTests(unittest.TestCase):
    def make_app(self) -> TriageApp:
        app = TriageApp.__new__(TriageApp)
        app._busy = False
        app._closing_after_hash = False
        app._set_busy = MagicMock()
        app._on_error = MagicMock()
        app.root = MagicMock()
        app.status_var = MagicMock()
        app.btn_clear = MagicMock()
        app.btn_save = MagicMock()
        app.btn_actions = MagicMock()
        return app

    def test_worker_start_failure_releases_controls(self) -> None:
        app = self.make_app()
        with patch("triage_gui.threading.Thread") as thread:
            thread.return_value.start.side_effect = RuntimeError(
                "cannot start thread"
            )
            app._start_hash_baseline_comparison(
                Path("sample"), Path("baseline")
            )
        app._on_error.assert_called_once()
        app.btn_clear.set_enabled.assert_called_with(True)
        app.btn_save.set_enabled.assert_called_with(True)
        app.btn_actions.set_enabled.assert_called_with(True)

    def test_cancel_during_history_wait_is_not_an_error(self) -> None:
        app = self.make_app()
        app._finish_hash_cancelled = MagicMock()
        report = {
            "algorithm": "SHA-256",
            "modified": [],
            "added": [],
            "removed": [],
            "unchanged_count": 1,
        }
        with (
            patch("triage_gui.threading.Thread") as thread,
            patch(
                "triage_gui.compare_hash_baseline",
                return_value=report,
            ),
            patch(
                "triage_gui.record_hash_check",
                side_effect=InterruptedError("cancelled"),
            ),
        ):
            app._start_hash_baseline_comparison(
                Path("sample"), Path("baseline")
            )
            thread.call_args.kwargs["target"]()
            app.root.after.call_args.args[1]()
        app._finish_hash_cancelled.assert_called_once()
        app._on_error.assert_not_called()


class HashHistoryVerificationTests(unittest.TestCase):
    def test_write_mismatch_is_reported_and_retry_succeeds(self) -> None:
        entry = {"operation_id": "test-operation", "operation": "compare"}
        with TemporaryDirectory() as directory:
            path = Path(directory) / "history.json"

            def write_wrong(target: Path, _payload: bytes) -> None:
                write_atomic_bytes(target, b"[]")

            with patch("local_triage.write_atomic_bytes", write_wrong):
                with self.assertRaisesRegex(OSError, "verification failed"):
                    record_hash_check(entry, path)
            self.assertEqual(load_hash_check_history(path), [])
            record_hash_check(entry, path)
            self.assertEqual(len(load_hash_check_history(path)), 1)


if __name__ == "__main__":
    unittest.main()
