from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from local_triage import (
    ALL_PIPELINE_TOOLS,
    build_actionable_guidance,
    build_developer_release_checklist,
    render_markdown_report,
    run_selected_pipeline,
    summarize_analysis_status,
)
from source_inspection import inspect_python_source


class PythonSourceInspectionTests(unittest.TestCase):
    def test_scans_source_without_importing_or_executing_it(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            marker = root / "executed.txt"
            source = root / "sample.py"
            source.write_text(
                "\n".join(
                    [
                        "import subprocess",
                        "API_PASSWORD = 'not-a-placeholder'",
                        f"open({str(marker)!r}, 'w').write('executed')",
                        "requests.get('https://example.invalid/file')",
                        "eval('1 + 1')",
                        "def later():",
                        "    subprocess.run(['tool'])",
                        "if __name__ == '__main__':",
                        "    main()",
                    ]
                ),
                encoding="utf-8",
            )

            result = inspect_python_source(source, max_bytes=1024)

            categories = {item["category"] for item in result["findings"]}
            import_time = [
                item["detail"]
                for item in result["findings"]
                if item["category"] == "import_time_execution"
            ]
            self.assertEqual(result["status"], "ok")
            self.assertFalse(marker.exists())
            self.assertTrue(
                {
                    "hardcoded_secret",
                    "file_write_or_delete",
                    "network_or_download",
                    "dynamic_code",
                    "external_command",
                    "import_time_execution",
                }.issubset(categories)
            )
            self.assertNotIn("main", import_time)
            self.assertIn("execution_performed", result)
            self.assertFalse(result["execution_performed"])

    def test_reports_parse_errors_and_input_limit(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "broken.py"
            source.write_text("def broken(:\n", encoding="utf-8")
            invalid = inspect_python_source(source, max_bytes=1024)
            limited = inspect_python_source(source, max_bytes=2)

        self.assertEqual(invalid["status"], "error")
        self.assertIn("SyntaxError", invalid["error"])
        self.assertEqual(limited["status"], "limited")


class FileTypeRoutingTests(unittest.TestCase):
    @staticmethod
    def _fake_decepticon(path: Path, **_kwargs: object) -> dict[str, object]:
        return {
            "file": str(path),
            "symbols": {"risk_score": 0},
            "packer": {},
        }

    @staticmethod
    def _fake_extensions(
        _path: Path,
        names: list[str],
        _executables: dict[str, str],
        _rules: str,
        **_kwargs: object,
    ) -> dict[str, object]:
        return {
            "tools": {
                name: {"status": "ok", "summary": "checked", "output": []}
                for name in names
            }
        }

    def test_python_routes_to_ast_checks_and_marks_binary_tools_na(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "sample.py"
            target.write_text("print('hello')\n", encoding="utf-8")
            with (
                patch(
                    "local_triage.analyze_file",
                    side_effect=self._fake_decepticon,
                ),
                patch(
                    "local_triage.run_rea_inspection",
                    side_effect=AssertionError("REA must not run for Python"),
                ),
                patch(
                    "local_triage.run_extension_tools",
                    side_effect=self._fake_extensions,
                ) as run_tools,
            ):
                report = run_selected_pipeline(
                    target,
                    list(ALL_PIPELINE_TOOLS),
                    {},
                    "",
                )["report"]

        self.assertEqual(run_tools.call_args.args[1], ["yara"])
        self.assertEqual(report["source_inspection"]["status"], "ok")
        self.assertEqual(report["tools"]["capa"]["status"], "not_applicable")
        self.assertEqual(report["tools"]["floss"]["status"], "not_applicable")
        self.assertEqual(report["pipeline"]["analysis_status"], "complete")
        guidance = build_actionable_guidance(report)
        self.assertIn("파일을 import하거나 실행하지 않았습니다", guidance)
        self.assertIn("REA, CAPA, FLOSS", guidance)
        self.assertIn("ASLR / DEP / CFG", guidance)
        self.assertIn("실행 시 동작은 확인되지 않았습니다", guidance)
        markdown = render_markdown_report(report)
        self.assertIn("Analysis Status**: 완료", markdown)
        self.assertIn("Python Source Static Inspection", markdown)
        self.assertIn("not_applicable", markdown)

    def test_model_routes_to_existing_inspector_and_marks_binary_tools_na(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "model.gguf"
            payload = b"GGUF" + struct.pack("<IQQ", 3, 10, 5) + b"\x00" * 32
            target.write_bytes(payload)
            with (
                patch(
                    "local_triage.analyze_file",
                    side_effect=self._fake_decepticon,
                ),
                patch(
                    "local_triage.run_rea_inspection",
                    side_effect=AssertionError("REA should not run for models"),
                ),
                patch(
                    "local_triage.run_extension_tools",
                    side_effect=self._fake_extensions,
                ) as run_tools,
            ):
                report = run_selected_pipeline(
                    target,
                    list(ALL_PIPELINE_TOOLS),
                    {},
                    "",
                )["report"]

        self.assertEqual(run_tools.call_args.args[1], ["yara"])
        self.assertEqual(report["model_inspection"]["format"], "gguf")
        self.assertEqual(report["tools"]["capa"]["status"], "not_applicable")
        self.assertEqual(report["tools"]["floss"]["status"], "not_applicable")
        self.assertEqual(report["pipeline"]["analysis_status"], "complete")

    def test_batch_script_marks_binary_tools_and_hardening_as_na(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "start.bat"
            target.write_text("@echo off\necho ready\n", encoding="utf-8")
            with (
                patch(
                    "local_triage.analyze_file",
                    side_effect=self._fake_decepticon,
                ),
                patch(
                    "local_triage.run_rea_inspection",
                    side_effect=AssertionError("REA must not run for scripts"),
                ),
                patch(
                    "local_triage.run_extension_tools",
                    side_effect=self._fake_extensions,
                ) as run_tools,
            ):
                report = run_selected_pipeline(
                    target,
                    list(ALL_PIPELINE_TOOLS),
                    {},
                    "",
                )["report"]

        self.assertEqual(run_tools.call_args.args[1], ["yara"])
        self.assertEqual(report["tools"]["capa"]["status"], "not_applicable")
        self.assertEqual(report["tools"]["floss"]["status"], "not_applicable")
        self.assertEqual(report["batch_inspection"]["status"], "ok")
        self.assertEqual(report["pipeline"]["analysis_status"], "complete")
        guidance = build_actionable_guidance(report)
        self.assertIn("ASLR / DEP / CFG", guidance)
        self.assertIn("ASLR (주소 공간 무작위화): 해당 없음", guidance)
        self.assertIn("Authenticode): 해당 없음", guidance)
        self.assertIn("검사한 위험 패턴과 일치 항목 없음", guidance)
        self.assertIn("배치 파일은 실행하지 않았습니다", guidance)
        self.assertIn(
            "완료는 적용 가능한 정적 검사가 종료됐다는 뜻이며",
            guidance,
        )
        self.assertNotIn("현재 지표는 양호하지만", guidance)
        self.assertNotIn("CAPA, FLOSS 단계는 결과를 확인할 수 없습니다", guidance)
        markdown = render_markdown_report(report)
        self.assertIn("Batch Script Static Inspection", markdown)
        self.assertIn("Batch script was not executed", markdown)

    def test_analysis_status_distinguishes_na_failure_and_uninspected(
        self,
    ) -> None:
        self.assertEqual(
            summarize_analysis_status([{"status": "not_applicable"}]),
            "not_applicable",
        )
        self.assertEqual(
            summarize_analysis_status([{"status": "error"}]),
            "failed",
        )
        self.assertEqual(
            summarize_analysis_status(
                [{"status": "ok"}, {"status": "not_configured"}]
            ),
            "partial",
        )
        self.assertEqual(
            summarize_analysis_status([{"status": "skipped"}]),
            "not_inspected",
        )


if __name__ == "__main__":
    unittest.main()
