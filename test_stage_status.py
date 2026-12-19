"""Regression tests for stage status classification and analyzed_at."""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from local_triage import (
    ALL_PIPELINE_TOOLS,
    _execute_extension_tool,
    record_recent_history,
    render_html_report,
    render_markdown_report,
    run_selected_pipeline,
)
from stage_status import (
    classify_stage_display_status,
    count_stage_display_statuses,
    format_pipeline_display,
    format_pipeline_status_line,
    format_stage_status_badge,
    is_unsupported_format_output,
)


class StageStatusClassificationTests(unittest.TestCase):
    def test_four_canonical_badges_and_counts(self) -> None:
        self.assertEqual(format_stage_status_badge("ok"), "✅ 검사 성공")
        self.assertEqual(
            format_stage_status_badge("not_applicable"), "⚪ 해당 없음"
        )
        self.assertEqual(format_stage_status_badge("skipped"), "🟡 검사 생략")
        self.assertIn("🟡 검사 생략", format_stage_status_badge("limited"))
        self.assertIn(
            "🟡 검사 생략", format_stage_status_badge("not_configured")
        )
        self.assertEqual(format_stage_status_badge("error"), "🔴 검사 오류")
        self.assertIn("🔴 검사 오류", format_stage_status_badge("timeout"))

        stages = [
            {"name": "decepticon", "status": "ok"},
            {"name": "rea", "status": "not_applicable"},
            {"name": "capa", "status": "not_applicable"},
            {"name": "floss", "status": "skipped"},
            {"name": "yara", "status": "error"},
        ]
        counts = count_stage_display_statuses(stages)
        self.assertEqual(counts["ok"], 1)
        self.assertEqual(counts["not_applicable"], 2)
        self.assertEqual(counts["skipped"], 1)
        self.assertEqual(counts["error"], 1)

        line = format_pipeline_status_line(stages, 1.25)
        self.assertIn("✅ 검사 성공 1", line)
        self.assertIn("⚪ 해당 없음 2", line)
        self.assertIn("🟡 검사 생략 1", line)
        self.assertIn("🔴 검사 오류 1", line)

    def test_unsupported_format_output_vs_real_error(self) -> None:
        self.assertTrue(
            is_unsupported_format_output(
                "capa", "ERROR: unsupported file format: text"
            )
        )
        self.assertTrue(
            is_unsupported_format_output(
                "floss", "pefile.PEFormatError: DOS Header magic not found."
            )
        )
        self.assertFalse(
            is_unsupported_format_output("capa", "Permission denied")
        )
        self.assertFalse(
            is_unsupported_format_output("yara", "unsupported file format")
        )
        self.assertEqual(classify_stage_display_status("timeout"), "error")

    def test_extension_tool_classifies_unsupported_format_as_na(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "unknown.dat"
            target.write_bytes(b"plain non-pe data")
            fake_exe = Path(tmp) / "capa.exe"
            fake_exe.write_bytes(b"stub")

            with (
                patch(
                    "local_triage._resolve_tool_executable",
                    return_value=fake_exe,
                ),
                patch(
                    "local_triage._tool_version",
                    return_value=("10.0.0", ""),
                ),
                patch(
                    "local_triage._run_subprocess_cancellable",
                    return_value=(1, "", "Unsupported file format", ""),
                ),
            ):
                res_na = _execute_extension_tool("capa", target, "", "")

            self.assertEqual(res_na["status"], "not_applicable")

            with (
                patch(
                    "local_triage._resolve_tool_executable",
                    return_value=fake_exe,
                ),
                patch(
                    "local_triage._tool_version",
                    return_value=("10.0.0", ""),
                ),
                patch(
                    "local_triage._run_subprocess_cancellable",
                    return_value=(2, "", "Permission denied", ""),
                ),
            ):
                res_err = _execute_extension_tool("capa", target, "", "")

            self.assertEqual(res_err["status"], "error")


class UnsupportedDocumentAndDateTests(unittest.TestCase):
    def test_text_file_marks_pe_tools_na_and_records_analyzed_at(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "notes.txt"
            target.write_text("hello world\n", encoding="utf-8")

            def fake_decepticon(path: Path, **_kwargs: object) -> dict:
                return {
                    "file": str(path),
                    "symbols": {"risk_score": 0},
                    "packer": {},
                }

            def fake_ext(
                _path: Path,
                names: list[str],
                _exes: dict[str, str],
                _rules: str,
                **_kwargs: object,
            ) -> dict:
                return {
                    "tools": {
                        n: {
                            "status": "ok",
                            "summary": "0 match",
                            "output": [],
                        }
                        for n in names
                    }
                }

            with (
                patch("local_triage.analyze_file", side_effect=fake_decepticon),
                patch(
                    "local_triage.run_rea_inspection",
                    side_effect=AssertionError("REA must not run on .txt"),
                ),
                patch("local_triage.run_extension_tools", side_effect=fake_ext),
            ):
                result = run_selected_pipeline(
                    target, list(ALL_PIPELINE_TOOLS), {}, ""
                )

            report = result["report"]
            self.assertEqual(
                report["tools"]["capa"]["status"], "not_applicable"
            )
            self.assertEqual(
                report["tools"]["floss"]["status"], "not_applicable"
            )
            self.assertEqual(report["tools"]["yara"]["status"], "ok")
            self.assertEqual(report["pipeline"]["analysis_status"], "complete")

            analyzed_at = report.get("analyzed_at", "")
            self.assertRegex(
                analyzed_at, r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$"
            )
            self.assertEqual(report["pipeline"]["analyzed_at"], analyzed_at)

            pipe_txt = format_pipeline_display(report["pipeline"], lang="ko")
            self.assertIn(analyzed_at, pipe_txt)
            self.assertIn("⚪ 해당 없음", pipe_txt)
            self.assertIn("✅ 검사 성공", pipe_txt)

            md = render_markdown_report(report, lang="ko")
            self.assertIn(analyzed_at, md)
            html_doc = render_html_report(report, lang="ko")
            self.assertIn(analyzed_at, html_doc)
            self.assertIn("⚪ 해당 없음", html_doc)

            hist_path = Path(tmp) / "history.json"
            hist = record_recent_history(report, path=hist_path)
            self.assertEqual(hist[0]["timestamp"], analyzed_at)


if __name__ == "__main__":
    unittest.main()
