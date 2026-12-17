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

    def test_english_language_has_no_korean_in_search_bar_cards_or_ai_tab(self):
        import re

        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        app = TriageApp(root)
        app._apply_language("en", persist=False)
        sample_report = {
            "file": "C:/temp/sample.exe",
            "sha256": "47e154fbf3db649f659c64edfcc93f8fdba6ed788794beb0a461189dac93b3ec",
            "binary": {"format": "pe", "architecture": "x86_64", "bitness": 64},
            "packer": {"likely_packed": False, "packer": None, "entropy": 6.643},
            "symbols": {"risk_score": 11},
            "pipeline": {
                "analysis_status": "partial",
                "stages": [
                    {"name": "decepticon", "status": "ok"},
                    {"name": "floss", "status": "error"},
                ],
            },
            "tools": {
                "yara": {"status": "ok", "output": []},
                "capa": {"status": "ok", "output": {"rules": {f"r{i}": {} for i in range(20)}}},
                "floss": {"status": "error"},
            },
        }
        app._render_results(
            sample_report,
            {"available": False},
            app._t("ai_static_only_notice"),
            record_history=False,
            ai_notice_key="ai_static_only_notice",
        )
        if app.txt_ai in app._pending_tab_texts:
            app._load_pending_text(app.txt_ai)
        deadline = time.monotonic() + 5
        while app.txt_ai in app._generating_texts and time.monotonic() < deadline:
            root.update()
            time.sleep(0.005)
        root.update()
        if app.txt_static in app._pending_tab_texts:
            app._load_pending_text(app.txt_static)
        while app.txt_static in app._generating_texts and time.monotonic() < deadline:
            root.update()
            time.sleep(0.005)
        root.update()
        fields = [
            app.lbl_search.cget("text"),
            app.btn_search_prev._text,
            app.btn_search_next._text,
            app.btn_web_view._text,
            app.meta_labels["packer"].cget("text"),
            app.meta_labels["risk"].cget("text"),
            app.txt_ai.get("1.0", "end").strip(),
            app.txt_static.get("1.0", "end").strip(),
        ]
        for value in fields:
            self.assertIsNone(re.search(r"[가-힣]", value), value)
        self.assertEqual(app.meta_labels["packer"].cget("text"), "Normal (None, Entropy 6.643)")
        self.assertIn("[Partial]", app.meta_labels["risk"].cget("text"))
        self.assertIn("=== [Local LLM Summary] ===", app.txt_ai.get("1.0", "end"))
        self.assertIn("=== File Hashes ===", app.txt_static.get("1.0", "end"))
        self.assertIn("=== [Developer Pre-Release Security & False-Positive Check] ===", app.txt_static.get("1.0", "end"))

        from local_triage import format_extension_tool_display, render_html_report

        tool_txt = format_extension_tool_display("capa", {"status": "not_applicable", "duration_seconds": 0.0}, lang="en")
        self.assertIsNone(re.search(r"[가-힣]", tool_txt), tool_txt)
        html_out = render_html_report(sample_report, app._t("ai_static_only_notice"), lang="en")
        self.assertIsNone(re.search(r"[가-힣]", html_out))
        self.assertIn("View / Print Layout:", html_out)
        self.assertIn("Status: Partial", html_out)

        from i18n import tr

        self.assertFalse(tr("ar", "nav_tools").startswith("\u200f"))
        self.assertFalse(tr("ar", "llm_fail").startswith("\u200f"))
        self.assertEqual(app._t("st_web_opened").format(name="triage_preview.html"), "Opened web viewer: triage_preview.html")


if __name__ == "__main__":
    unittest.main()
