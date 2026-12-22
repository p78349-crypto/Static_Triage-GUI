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

    def test_query_local_llm_handles_timeout_without_raising(self):
        from local_triage import query_local_llm

        with patch(
            "local_triage.urllib.request.urlopen",
            side_effect=TimeoutError("timed out"),
        ) as urlopen:
            res = query_local_llm(
                {"file": "sample.exe", "size_bytes": 10},
                base_url="http://127.0.0.1:8038/v1",
                model="test-model",
                unlimited=True,
            )
            self.assertIn("LLM 연결 실패", res)
            self.assertIn("timed out", res)
            self.assertEqual(urlopen.call_args.kwargs["timeout"], 300)

    def test_control_panel_direct_settings_apply_and_persist(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        app = TriageApp(root)
        app.capa_timeout_var.set("900")
        app.tool_timeout_var.set("240")
        app.llm_timeout_var.set("450")
        app.static_limit_var.set("512")

        with patch("triage_gui.save_settings") as save_mock:
            ok = app._apply_control_panel_settings()

        self.assertTrue(ok)
        self.assertEqual(app._capa_timeout_seconds, 900)
        self.assertEqual(app._tool_timeout_seconds, 240)
        self.assertEqual(app._llm_timeout_seconds, 450)
        self.assertEqual(app._static_analysis_limit_mib, 512)
        saved_payload = save_mock.call_args.args[2]
        self.assertEqual(saved_payload["capa_timeout_seconds"], 900)
        self.assertEqual(saved_payload["tool_timeout_seconds"], 240)
        self.assertEqual(saved_payload["llm_timeout_seconds"], 450)
        self.assertEqual(saved_payload["decepticon_limit_mib"], 512)

        app.llm_unlimited_var.set(True)
        with patch("triage_gui.save_settings") as reset_save_mock:
            app._restore_low_spec_defaults()

        self.assertEqual(app._capa_timeout_seconds, 180)
        self.assertEqual(app._tool_timeout_seconds, 180)
        self.assertEqual(app._llm_timeout_seconds, 120)
        self.assertEqual(app._static_analysis_limit_mib, 64)
        self.assertFalse(app.llm_unlimited_var.get())
        self.assertEqual(app._enabled_tools_list(), ["decepticon", "rea"])
        reset_payload = reset_save_mock.call_args.args[2]
        self.assertEqual(reset_payload["capa_timeout_seconds"], 180)
        self.assertEqual(reset_payload["decepticon_limit_mib"], 64)
        self.assertEqual(
            reset_payload["tool_enabled"],
            {"decepticon": True, "rea": True, "capa": False, "floss": False, "yara": False},
        )

        with patch("triage_gui.save_settings") as nolimit_save_mock:
            app._enable_no_limits()

        self.assertEqual(app._capa_timeout_seconds, 0)
        self.assertEqual(app._tool_timeout_seconds, 0)
        self.assertEqual(app._llm_timeout_seconds, 0)
        self.assertEqual(app._static_analysis_limit_mib, 0)
        self.assertTrue(app.llm_unlimited_var.get())
        self.assertEqual(app._enabled_tools_list(), ["decepticon", "rea", "capa", "floss", "yara"])
        self.assertEqual(app._effective_analysis_limit_bytes(), 100 * 1024 * 1024 * 1024)
        nolimit_payload = nolimit_save_mock.call_args.args[2]
        self.assertEqual(nolimit_payload["capa_timeout_seconds"], 0)
        self.assertEqual(nolimit_payload["llm_timeout_seconds"], 0)

    def test_bottom_help_and_status_visible_on_initial_startup(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        app = TriageApp(root)
        root.update_idletasks()
        root.update()
        help_y = app.lbl_help.winfo_rooty()
        help_h = app.lbl_help.winfo_height()
        root_y = root.winfo_rooty()
        root_h = root.winfo_height()
        self.assertGreater(help_h, 1)
        self.assertLessEqual(help_y + help_h, root_y + root_h + 2)

    def test_control_panel_buttons_and_readiness_not_clipped_at_default_width(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        app = TriageApp(root)
        app._select_nav_tab("tools")
        root.update_idletasks()
        root.update()
        row = app.btn_no_limits.master
        self.assertGreaterEqual(app.btn_apply_settings.winfo_width(), 80)
        self.assertGreaterEqual(app.btn_reset_settings.winfo_width(), 110)
        self.assertGreaterEqual(app.btn_no_limits.winfo_width(), 108)
        self.assertLessEqual(
            app.btn_no_limits.winfo_x() + app.btn_no_limits.winfo_width(),
            row.winfo_width() + 2,
        )
        self.assertGreater(app.lbl_readiness.winfo_height(), 1)

    def test_reanalyze_ai_button_enables_only_when_report_exists(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        app = TriageApp(root)
        root.update()
        self.assertFalse(app.btn_reanalyze_ai._enabled)

        sample_report = {
            "file": "sample.exe",
            "size_bytes": 128,
            "sha256": "a" * 64,
            "binary": {"format": "pe", "architecture": "x64", "bitness": 64},
            "packer": {"likely_packed": False, "max_entropy": 4.2},
            "symbols": {"risk_score": 1, "severity": "low"},
            "tools": {},
            "pipeline": {"stages": [], "order": ["decepticon"]},
        }
        app._render_results(sample_report, None, "[static only]", record_history=False)
        self.assertTrue(app.btn_reanalyze_ai._enabled)

        app.clear_results()
        self.assertFalse(app.btn_reanalyze_ai._enabled)

    def test_language_button_always_displays_english_label(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        app = TriageApp(root)
        for lang_code in ("ko", "en", "ja", "ar"):
            app._apply_language(lang_code, persist=False)
            self.assertEqual(app.btn_lang._text, "Language ▾")

    def test_apply_ai_reanalysis_clears_static_notice_key(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        app = TriageApp(root)
        sample_report = {
            "file": "sample.exe",
            "size_bytes": 128,
            "sha256": "a" * 64,
            "binary": {"format": "pe", "architecture": "x64", "bitness": 64},
            "packer": {"likely_packed": False, "max_entropy": 4.2},
            "symbols": {"risk_score": 1, "severity": "low"},
            "tools": {},
            "pipeline": {"stages": [], "order": ["decepticon"]},
        }
        app._render_results(
            sample_report,
            None,
            app._t("ai_static_only_notice"),
            ai_notice_key="ai_static_only_notice",
            record_history=False,
        )
        self.assertEqual(app._last_ai_notice_key, "ai_static_only_notice")

        with patch("triage_gui.record_recent_history"):
            app._apply_ai_reanalysis("실제 LLM 요약 본문")
        self.assertIsNone(app._last_ai_notice_key)
        app._apply_language("en", persist=False)
        self.assertEqual(app._last_ai_text, "실제 LLM 요약 본문")

    def test_render_folder_audit_shows_non_empty_body_when_test_flagged_is_zero(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        app = TriageApp(root)
        audit = {
            "root": r"D:\sample-app",
            "scanned_count": 2,
            "flagged_count": 0,
            "app_scanned_count": 1,
            "app_flagged_count": 0,
            "app_info_count": 0,
            "test_scanned_count": 1,
            "test_flagged_count": 0,
            "source_scanned_count": 1,
            "binary_scanned_count": 0,
            "incomplete": False,
            "release_checks": {"has_license": True, "has_dependency_manifest": True},
            "app_items": [
                {
                    "rel_path": "cli.py",
                    "entropy": 5.0,
                    "risk_score": 0,
                    "size_bytes": 1024,
                    "secret_count": 0,
                    "security_hint_count": 0,
                    "is_runtime": False,
                    "is_test": False,
                    "flags": ["양호"],
                },
                {
                    "rel_path": "test_audio.py",
                    "entropy": 5.1,
                    "risk_score": 0,
                    "size_bytes": 4937,
                    "secret_count": 0,
                    "security_hint_count": 0,
                    "is_runtime": False,
                    "is_test": True,
                    "flags": ["참고_평문_PY"],
                },
            ],
            "items": [],
        }
        audit["items"] = list(audit["app_items"])
        with patch.object(app, "_record_folder_audit_history", create=True), patch.object(app, "check_llm_health"):
            app._render_folder_audit(audit, "")
        self.assertIn("주의 항목 없음 — test_audio.py (참고_평문_PY, 4937 B)", app._last_folder_text)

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
