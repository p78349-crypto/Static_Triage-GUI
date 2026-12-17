from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from batch_inspection import inspect_batch_script
from local_triage import (
    build_actionable_guidance,
    build_developer_release_checklist,
    format_batch_finding_details,
    render_markdown_report,
)


class BatchScriptInspectionTests(unittest.TestCase):
    def test_external_batch_command_has_actionable_details(self) -> None:
        report = {
            "file": "start.bat",
            "sha256": "abc123",
            "symbols": {"risk_score": 0},
            "binary": {},
            "packer": {},
            "pipeline": {
                "analysis_status": "complete",
                "stages": [{"name": "batch_script", "status": "ok"}],
            },
            "batch_inspection": {
                "status": "ok",
                "counts": {"external_command": 1},
                "findings": [
                    {
                        "category": "external_command",
                        "line": 7,
                        "detail": "External command or launcher token",
                        "command_preview": (
                            'call "bat\\EPUB번역교정.bat" %*'
                        ),
                        "execution_target": "bat\\EPUB번역교정.bat",
                    }
                ],
            },
        }

        guidance = build_actionable_guidance(report)
        self.assertIn("발견 위치: 7행", guidance)
        self.assertIn("명령 종류: 하위 배치 스크립트 호출", guidance)
        self.assertIn("명령 내용(민감정보 마스킹):", guidance)
        self.assertIn('call "bat\\EPUB번역교정.bat" %*', guidance)
        self.assertIn(
            "실행 대상(추정): bat\\EPUB번역교정.bat",
            guidance,
        )
        self.assertIn("위험 분류: 검토 필요", guidance)
        self.assertIn("실행 여부: 실행하지 않음", guidance)
        self.assertIn(
            "호출된 배치 스크립트의 내용과 전달 인수를 확인하세요",
            guidance,
        )
        self.assertIn("하위 배치 스크립트 호출 1건", guidance)
        self.assertNotIn("외부 명령 실행 1건", guidance)
        self.assertIn(
            "완료는 적용 가능한 정적 검사가 종료됐다는 뜻이며",
            guidance,
        )

        markdown = render_markdown_report(report, lang="en")
        self.assertIn("Location: line 7", markdown)
        self.assertIn("Command type: Batch script invocation", markdown)
        self.assertIn('call "bat\\EPUB번역교정.bat" %*', markdown)
        self.assertIn(
            "Execution target (estimated): bat\\EPUB번역교정.bat",
            markdown,
        )
        self.assertIn("Risk classification: Review required", markdown)
        self.assertIn("Execution status: Not executed", markdown)
        self.assertIn(
            "Review the called batch script and forwarded arguments",
            markdown,
        )
        self.assertIn(
            "Complete means applicable static checks finished",
            markdown,
        )

    def test_external_command_preview_redacts_credentials(self) -> None:
        commands = [
            'start "" "C:\\Program Files\\Setup\\installer.exe" '
            '--api-key="api secret phrase" --password "private pass phrase"',
            "curl.exe -u user:basic-pass "
            "https://alice:url-pass@example.invalid/file?access_token=query-secret "
            '-H "Authorization: Bearer bearer-secret"',
        ]
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "preview.bat"
            target.write_text("\n".join(commands), encoding="utf-8")
            result = inspect_batch_script(target, max_bytes=4096)

        external = [
            item
            for item in result["findings"]
            if item["category"] == "external_command"
        ]
        self.assertEqual(len(external), 2)
        first_preview = external[0]["command_preview"]
        second_preview = external[1]["command_preview"]
        self.assertIn('--api-key="[REDACTED]"', first_preview)
        self.assertIn('--password "[REDACTED]"', first_preview)
        self.assertIn("https://[REDACTED]@", second_preview)
        self.assertIn("-u [REDACTED]", second_preview)
        self.assertIn("Authorization: [REDACTED]", second_preview)
        self.assertNotIn("api secret phrase", repr(result))
        self.assertNotIn("private pass phrase", repr(result))
        self.assertNotIn("basic-pass", repr(result))
        self.assertNotIn("url-pass", repr(result))
        self.assertNotIn("query-secret", repr(result))
        self.assertNotIn("bearer-secret", repr(result))
        self.assertEqual(
            external[0]["execution_target"],
            "C:\\Program Files\\Setup\\installer.exe",
        )
        self.assertEqual(external[1]["execution_target"], "curl.exe")
        self.assertIn(
            "Command type: External program invocation",
            "\n".join(format_batch_finding_details(external[1], "en")),
        )

    def test_scans_risky_command_patterns_and_hides_secret_values(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "setup.bat"
            target.write_text(
                "\n".join(
                    [
                        "rem powershell -Command ignored",
                        ":: curl https://ignored.invalid",
                        "powershell.exe -NoProfile",
                        "curl.exe -o payload.exe https://example.invalid/a",
                        "netsh advfirewall set allprofiles state off",
                        "sc.exe create SampleSvc binPath= sample.exe",
                        "net session",
                        "del /q old.dat",
                        "echo replaced > config.ini",
                        "set API_TOKEN=private-value-123",
                        "set PASSWORD=%PASSWORD%",
                    ]
                ),
                encoding="utf-8",
            )

            result = inspect_batch_script(target, max_bytes=4096)

        categories = {item["category"] for item in result["findings"]}
        self.assertEqual(result["status"], "ok")
        self.assertFalse(result["execution_performed"])
        self.assertTrue(
            {
                "powershell_execution",
                "external_command",
                "network_download",
                "system_configuration_change",
                "admin_privilege",
                "file_delete_or_overwrite",
                "hardcoded_secret",
            }.issubset(categories)
        )
        self.assertNotIn("private-value-123", repr(result["findings"]))
        self.assertEqual(result["counts"]["hardcoded_secret"], 1)

    def test_batch_report_marks_authenticode_na_and_script_policy_unchecked(
        self,
    ) -> None:
        report = {
            "file": "start.bat",
            "symbols": {"risk_score": 0},
            "binary": {},
            "packer": {},
        }

        checklist = build_developer_release_checklist(report)

        self.assertEqual(
            checklist["hardening"]["디지털 서명 (Authenticode)"],
            "not_applicable",
        )
        self.assertEqual(checklist["script_signature_policy"], "not_checked")
        self.assertIn("배치 스크립트 서명 정책: 미검사", checklist["formatted_text"])
