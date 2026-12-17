import threading
import time
import tkinter as tk
import unittest
from unittest.mock import MagicMock

from triage_gui import TriageApp


class LazyResultTests(unittest.TestCase):
    def test_inactive_generator_is_not_run_until_tab_is_open(self):
        app = TriageApp.__new__(TriageApp)
        widget = MagicMock()
        app._pending_tab_texts = {}
        app._text_gen = {}
        app._generating_texts = set()
        app._active_text_widget = MagicMock(return_value=None)
        app._set_text = MagicMock()
        make_text = MagicMock(return_value="result")
        app._set_lazy_generated(widget, make_text)
        make_text.assert_not_called()
        self.assertIn(widget, app._pending_tab_texts)

    def test_generated_text_is_computed_outside_main_thread(self):
        app = TriageApp.__new__(TriageApp)
        widget = MagicMock()
        app.root = MagicMock()
        app._pending_tab_texts = {}
        app._text_gen = {}
        app._generating_texts = set()
        app._active_text_widget = MagicMock(return_value=widget)
        def set_text(w, text):
            app._text_gen[w] = app._text_gen.get(w, 0) + 1
        app._set_text = MagicMock(side_effect=set_text)
        executed = threading.Event()
        worker_ids = []

        def make_text():
            worker_ids.append(threading.get_ident())
            executed.set()
            return "result"

        app._set_lazy_generated(widget, make_text)
        self.assertTrue(executed.wait(5))
        self.assertNotEqual(worker_ids, [threading.get_ident()])

    def test_old_worker_cannot_replace_newer_result(self):
        app = TriageApp.__new__(TriageApp)
        widget = MagicMock()
        app.root = MagicMock()
        app._pending_tab_texts = {}
        app._text_gen = {}
        app._generating_texts = set()
        app._active_text_widget = MagicMock(return_value=widget)
        def set_text(w, text):
            app._text_gen[w] = app._text_gen.get(w, 0) + 1
        app._set_text = MagicMock(side_effect=set_text)
        done = threading.Event()

        def make_text():
            done.set()
            return "old"

        app._set_lazy_generated(widget, make_text)
        self.assertTrue(done.wait(5))
        callback = app.root.after.call_args.args[1]
        app._set_text(widget, "new")
        callback()
        self.assertEqual(app._set_text.call_args.args[1], "new")

    def test_widget_loads_complete_text_and_saves_before_chunks_finish(self):
        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        widget = tk.Text(root)
        app = TriageApp.__new__(TriageApp)
        app.root = root
        app._pending_tab_texts = {}
        app._text_gen = {}
        app._text_contents = {}
        app._generating_texts = set()
        app._loading_texts = set()
        app._active_text_widget = MagicMock(return_value=widget)
        text = "a" * 140000 + "last"
        app._set_lazy_generated(widget, lambda: text)
        deadline = time.monotonic() + 5
        while widget not in app._loading_texts and time.monotonic() < deadline:
            root.update()
            time.sleep(0.005)
        self.assertIn(widget, app._loading_texts)
        self.assertEqual(app._get_tab_text(widget), text)
        while widget in app._loading_texts and time.monotonic() < deadline:
            root.update()
            time.sleep(0.005)
        self.assertNotIn(widget, app._loading_texts)
        self.assertEqual(widget.get("1.0", "end-1c"), text)


if __name__ == "__main__":
    unittest.main()
