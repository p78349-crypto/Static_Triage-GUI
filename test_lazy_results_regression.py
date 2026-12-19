import threading
import time
import tkinter as tk
import unittest
from unittest.mock import MagicMock, patch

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

    def test_llm_messages_end_with_selected_language_instruction(self):
        from local_triage import (
            LLM_OUTPUT_LANGUAGE_INSTRUCTIONS,
            _llm_messages,
        )

        for lang, instruction in LLM_OUTPUT_LANGUAGE_INSTRUCTIONS.items():
            messages = _llm_messages("system task", "user task", lang)
            self.assertEqual(
                messages[0]["content"],
                f"system task\n\n{instruction}",
            )
            self.assertEqual(
                messages[1]["content"],
                f"user task\n\n{instruction}",
            )

    def test_all_llm_query_types_pass_english_language_constraint(self):
        import json

        from local_triage import (
            query_folder_audit_llm,
            query_local_llm,
            query_pc_audit_llm,
        )

        response = MagicMock()
        response.__enter__.return_value = response
        response.__exit__.return_value = False
        response.read.return_value = json.dumps(
            {"choices": [{"message": {"content": "English summary"}}]}
        ).encode()
        queries = (
            (
                query_local_llm,
                {"file": "sample.exe", "kind": "static_file"},
            ),
            (
                query_folder_audit_llm,
                {"items": [], "app_items": [], "root": "sample"},
            ),
            (
                query_pc_audit_llm,
                {"kind": "local_pc_audit"},
            ),
        )

        for query, payload in queries:
            with patch(
                "local_triage.urllib.request.urlopen",
                return_value=response,
            ) as urlopen:
                self.assertEqual(
                    query(
                        payload,
                        base_url="http://127.0.0.1:11434/v1",
                        model="test",
                        lang="en",
                    ),
                    "English summary",
                )
                request = urlopen.call_args.args[0]
                body = json.loads(request.data)
                expected = (
                    "CRITICAL: You MUST write the entire response strictly "
                    "in English. Do not use Korean or any other language."
                )
                for message in body["messages"]:
                    self.assertTrue(message["content"].endswith(expected))

    def test_unlimited_mode_preserves_full_llm_input(self):
        import json

        from local_triage import build_llm_triage_payload, query_folder_audit_llm

        report = {
            "tools": {
                "yara": {
                    "status": "ok",
                    "output": [
                        {"rule": f"rule-{index}"}
                        for index in range(50)
                    ],
                }
            },
            "raw": "x" * 30000,
        }
        bounded = build_llm_triage_payload(report)
        full = build_llm_triage_payload(report, unlimited=True)
        self.assertLess(
            len(bounded["tools"]["yara"]["matches"]),
            len(full["tools"]["yara"]["output"]),
        )

        flagged = [
            {"name": f"file-{index}.py", "flags": ["주의"]}
            for index in range(50)
        ]
        audit = {
            "items": [],
            "app_items": flagged,
            "root": "sample",
        }
        response = MagicMock()
        response.__enter__.return_value = response
        response.__exit__.return_value = False
        response.read.return_value = json.dumps(
            {"choices": [{"message": {"content": "summary"}}]}
        ).encode()
        with patch(
            "local_triage.urllib.request.urlopen",
            return_value=response,
        ) as urlopen:
            query_folder_audit_llm(
                audit,
                base_url="http://127.0.0.1:11434/v1",
                model="test",
                unlimited=True,
            )
            body = json.loads(urlopen.call_args.args[0].data)
            prompt = body["messages"][1]["content"]
            payload = json.loads(
                prompt.split("```json\n", 1)[1].split("\n```", 1)[0]
            )
            self.assertEqual(len(payload["top_app_flagged_items"]), 50)

    def test_theme_and_expert_labels_cover_every_language(self):
        from i18n import (
            SUPPORTED_LANGUAGES,
            expert_unlimited_label,
            theme_label,
        )
        from theme import THEMES

        for lang, _label in SUPPORTED_LANGUAGES:
            self.assertTrue(expert_unlimited_label(lang))
            for theme_name in THEMES:
                self.assertTrue(theme_label(lang, theme_name))
        self.assertNotIn("다크", [theme_label("en", name) for name in THEMES])
        self.assertEqual(theme_label("ko", "다크"), "다크")

    def test_license_dialog_allows_corporate_internal_core_use(self):
        from i18n import tr

        self.assertIn("회사·기업 내부 업무", tr("ko", "lic_desc"))
        self.assertIn(
            "corporate/enterprise internal users",
            tr("en", "lic_desc"),
        )

    def test_expert_option_fits_single_ai_row_at_1024px(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        app = TriageApp(root)
        root.geometry("1024x768")
        app._apply_language("en", persist=False)
        app._select_nav_tab("ai")
        root.update()
        check = app.chk_llm_unlimited
        panel = app._sub_panels["ai"]
        self.assertEqual(check.master, panel)
        self.assertGreater(check.winfo_width(), 1)
        self.assertLess(
            check.winfo_x() + check.winfo_width(),
            panel.winfo_width(),
        )
        self.assertLessEqual(
            abs(check.winfo_y() - app.btn_ping.winfo_y()),
            2,
        )

    def test_button_help_hovers_temporarily_and_clicks_pin_on_right(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        app = TriageApp(root)
        app._apply_language("en", persist=False)
        root.update()

        button = app._nav_buttons["folder"]
        app._show_widget_help(button)
        hover_text = app.help_var.get()
        self.assertIn("Folder Audit", hover_text)
        self.assertNotRegex(hover_text, "[가-힣]")
        self.assertIsNone(app._pinned_help_widget)

        app._show_widget_help(button, pin=True)
        app._restore_help()
        self.assertIs(app._pinned_help_widget, button)
        self.assertEqual(app.help_var.get(), hover_text)

        other = app.btn_theme
        app._show_widget_help(other)
        self.assertIn("Theme", app.help_var.get())
        app._restore_help()
        self.assertEqual(app.help_var.get(), hover_text)
        self.assertEqual(app.lbl_help.cget("anchor"), "e")
        app._pinned_help_widget = None
        app._restore_help()
        root.update()
        single_line_height = app.lbl_help.winfo_reqheight()
        app._show_widget_help(app.chk_llm_unlimited, pin=True)
        root.update()
        self.assertEqual(int(app.lbl_help.cget("wraplength")), 0)
        self.assertEqual(app.lbl_help.winfo_reqheight(), single_line_height)
        self.assertIn("[Expert ∞]", app.help_var.get())
        app._set_help_text("x" * 500)
        root.update()
        self.assertTrue(app.help_var.get().endswith("…"))
        self.assertEqual(app.lbl_help.winfo_reqheight(), single_line_height)

    def test_button_help_templates_cover_every_language(self):
        from i18n import SUPPORTED_LANGUAGES, button_help_text

        for lang, _label in SUPPORTED_LANGUAGES:
            self.assertTrue(button_help_text(lang, "default"))
            for kind in ("nav", "run", "menu", "action", "toggle", "expert"):
                self.assertTrue(button_help_text(lang, kind, "Sample"))

    def test_result_tabs_show_hover_help_and_pin_clicked_tab(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        app = TriageApp(root)
        app._apply_language("en", persist=False)
        root.update()

        class Event:
            x = 40
            y = 12

        app._show_tab_help(app.notebook, "tab_ai")
        self.assertIn("AI Summary", app.help_var.get())
        self.assertIsNone(app._pinned_help_tab)

        original = app._tab_help_at
        app._tab_help_at = lambda _notebook, _x, _y: "tab_static"
        try:
            app._pin_tab_help(app.notebook, Event())
        finally:
            app._tab_help_at = original
        app._restore_help()
        self.assertEqual(app._pinned_help_tab[1], "tab_static")
        self.assertIn("Static Details", app.help_var.get())


if __name__ == "__main__":
    unittest.main()
