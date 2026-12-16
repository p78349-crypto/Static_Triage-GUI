from __future__ import annotations

import json
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from local_triage import (
    audit_directory,
    build_actionable_guidance,
    build_llm_triage_payload,
    compute_overall_triage_summary,
    configure_analysis_repositories,
    discover_tool_executables,
    discover_tool_repositories,
    export_html_bundle,
    extract_unified_iocs,
    _run_extension_tool,
    inspect_tool_readiness,
    is_trusted_hash,
    load_recent_history,
    record_recent_history,
    render_html_report,
    render_markdown_report,
    run_five_tool_analysis,
    run_extension_tools,
    run_selected_pipeline,
    toggle_trusted_hash,
)
from theme import load_settings, save_settings


class ExtensionToolTests(unittest.TestCase):
    def test_missing_executable_is_reported_without_running_process(self) -> None:
        target = Path("sample.exe")
        with (
            patch("local_triage._resolve_tool_executable", return_value=None),
            patch("local_triage.subprocess.run") as run,
        ):
            result = _run_extension_tool("capa", target, "", "")

        self.assertEqual(result["status"], "not_configured")
        run.assert_not_called()

    def test_repository_discovery_supports_sibling_and_selected_folder_layouts(self) -> None:
        expected_names = {
            "decepticon": "Decepticon-main",
            "rea": "rea-main",
            "capa": "capa-master",
            "floss": "flare-floss-master",
            "yara": "yara-master",
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            gui_dir = root / "Decepticon-Rea_Triage-GUI"
            gui_dir.mkdir()
            sibling_dirs = {
                name: root / folder for name, folder in expected_names.items()
            }
            for path in sibling_dirs.values():
                path.mkdir()
            with patch("local_triage._BASE_DIR", gui_dir):
                sibling_results = discover_tool_repositories()

            external_root = root / "external"
            external_root.mkdir()
            nested_dirs = {
                name: external_root / "vendor" / folder
                for name, folder in expected_names.items()
            }
            for path in nested_dirs.values():
                path.mkdir(parents=True)
            external_results = discover_tool_repositories(external_root)

        self.assertEqual(
            {name: Path(path).name for name, path in sibling_results.items()},
            expected_names,
        )
        self.assertEqual(
            {name: Path(path).name for name, path in external_results.items()},
            expected_names,
        )

    def test_selected_folder_search_is_bounded_and_rejects_missing_root(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            deep_repo = root.joinpath(*(["nested"] * 7), "capa-master")
            deep_repo.mkdir(parents=True)

            self.assertEqual(discover_tool_repositories(root), {})
            with self.assertRaises(FileNotFoundError):
                discover_tool_repositories(root / "missing")

    def test_discovered_repositories_configure_existing_decepticon_and_rea(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            rea_dir = root / "rea-main"
            rea_entry = rea_dir / "scripts" / "rea.mjs"
            rea_entry.parent.mkdir(parents=True)
            rea_entry.write_text("export {}", encoding="utf-8")
            decepticon_dir = root / "Decepticon-main"
            reversing_dir = (
                decepticon_dir
                / "packages"
                / "decepticon"
                / "decepticon"
                / "tools"
                / "reversing"
            )
            reversing_dir.mkdir(parents=True)
            (reversing_dir / "binary.py").write_text("", encoding="utf-8")

            with (
                patch("local_triage.REA_ENTRY"),
                patch("local_triage.REVERSING_DIR"),
            ):
                configure_analysis_repositories(
                    {"rea": str(rea_dir), "decepticon": str(decepticon_dir)}
                )
                from local_triage import REA_ENTRY, REVERSING_DIR

                self.assertEqual(REA_ENTRY, rea_entry)
                self.assertEqual(REVERSING_DIR, reversing_dir)

    def test_executable_detection_uses_found_repository_folder(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            repo = Path(temp_dir) / "capa-master"
            executable = repo / ".venv" / "Scripts" / "capa.exe"
            executable.parent.mkdir(parents=True)
            executable.write_bytes(b"")
            with (
                patch("local_triage.shutil.which", return_value=None),
                patch.dict(os.environ, {"CAPA_EXE": ""}),
            ):
                found = discover_tool_executables(None, {"capa": repo})

        self.assertEqual(found["capa"], str(executable.resolve()))

    def test_capa_json_output_is_parsed(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "sample.exe"
            target.write_bytes(b"sample")
            executable = Path(temp_dir) / "capa.exe"
            output = json.dumps({"rules": {"create service": {}}})
            completed = subprocess.CompletedProcess(
                args=[str(executable)], returncode=0, stdout=output, stderr=""
            )
            with (
                patch("local_triage._resolve_tool_executable", return_value=executable),
                patch("local_triage._tool_version", return_value=("capa test", "")),
                patch("local_triage.subprocess.run", return_value=completed) as run,
            ):
                result = _run_extension_tool("capa", target, str(executable), "")

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["version"], "capa test")
        self.assertEqual(result["output"], {"rules": {"create service": {}}})
        self.assertIn("--json", run.call_args.args[0])

    def test_yara_without_rules_is_not_reported_as_clean(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            rules_dir = Path(temp_dir) / "rules"
            rules_dir.mkdir()
            executable = Path(temp_dir) / "yara.exe"
            with (
                patch("local_triage._resolve_tool_executable", return_value=executable),
                patch("local_triage._tool_version", return_value=("YARA test", "")),
                patch("local_triage.subprocess.run") as run,
            ):
                result = _run_extension_tool(
                    "yara", Path(temp_dir) / "sample.exe", str(executable), str(rules_dir)
                )

        self.assertEqual(result["status"], "not_configured")
        self.assertIn("No .yar or .yara", result["summary"])
        run.assert_not_called()

    def test_yara_runs_all_rule_files_and_records_matches(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            rules_dir = root / "rules"
            rules_dir.mkdir()
            rule_file = rules_dir / "sample.yar"
            rule_file.write_text("rule sample { condition: true }", encoding="utf-8")
            target = root / "target.bin"
            target.write_bytes(b"sample")
            executable = root / "yara.exe"
            completed = subprocess.CompletedProcess(
                args=[str(executable)],
                returncode=0,
                stdout="sample_rule target.bin\n",
                stderr="",
            )
            with (
                patch("local_triage._resolve_tool_executable", return_value=executable),
                patch("local_triage._tool_version", return_value=("YARA test", "")),
                patch("local_triage.subprocess.run", return_value=completed) as run,
            ):
                result = _run_extension_tool(
                    "yara", target, str(executable), str(rules_dir)
                )

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["output"], ["sample_rule target.bin"])
        self.assertEqual(result["rule_files"], [str(rule_file.resolve())])
        self.assertIn(str(rule_file.resolve()), run.call_args.args[0])
        self.assertEqual(run.call_args.kwargs["cwd"], str(rules_dir.resolve()))

    def test_selected_tools_run_sequentially_in_requested_order(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "sample.exe"
            target.write_bytes(b"sample")
            calls: list[str] = []

            def fake_run(name: str, *_args: object) -> dict[str, str]:
                calls.append(name)
                return {"status": "ok"}

            progress: list[str] = []
            with patch("local_triage._run_extension_tool", side_effect=fake_run):
                result = run_extension_tools(
                    target,
                    ["floss", "capa"],
                    {},
                    "",
                    progress_callback=lambda name, _index, _total: progress.append(name),
                )

        self.assertEqual(calls, ["floss", "capa"])
        self.assertEqual(progress, ["floss", "capa"])
        self.assertEqual(list(result["tools"]), ["floss", "capa"])

    def test_file_pipeline_runs_all_five_stages_in_order_and_reports_progress(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "sample.exe"
            target.write_bytes(b"sample")
            calls: list[str] = []
            progress: list[tuple[str, int, int]] = []

            def fake_extensions(
                _target: Path,
                names: list[str],
                _paths: dict[str, str],
                _rules_path: str,
                progress_callback=None,
                cancel_event=None,
            ) -> dict[str, object]:
                for index, name in enumerate(names, start=1):
                    calls.append(name)
                    if progress_callback:
                        progress_callback(name, index, len(names))
                return {
                    "tools": {
                        name: {"status": "ok", "duration_seconds": 0.1, "summary": "done"}
                        for name in names
                    }
                }

            with (
                patch("local_triage.analyze_file", side_effect=lambda _target: calls.append("decepticon") or {"file": str(target)}),
                patch("local_triage.run_rea_inspection", side_effect=lambda _target: calls.append("rea") or {"available": True}),
                patch("local_triage.run_extension_tools", side_effect=fake_extensions),
            ):
                result = run_five_tool_analysis(
                    target,
                    {},
                    "",
                    progress_callback=lambda name, index, total: progress.append((name, index, total)),
                )

        self.assertEqual(calls, ["decepticon", "rea", "capa", "floss", "yara"])
        self.assertEqual([item[1] for item in progress], [1, 2, 3, 4, 5])
        self.assertEqual(
            result["report"]["pipeline"]["order"],
            ["decepticon", "rea", "capa", "floss", "yara"],
        )
        self.assertEqual(len(result["report"]["pipeline"]["stages"]), 5)

    def test_tool_results_are_included_in_exports(self) -> None:
        report = {
            "file": "sample.exe",
            "tools": {
                "yara": {
                    "status": "ok",
                    "summary": "1 match",
                    "output": ["<script>alert(1)</script>"],
                }
            },
        }

        markdown = render_markdown_report(report)
        html = render_html_report(report)

        self.assertIn("Extension Tools", markdown)
        self.assertIn("<script>alert(1)</script>", markdown)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)

    def test_tool_paths_are_persisted_with_gui_settings(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            settings_path = Path(temp_dir) / "settings.json"
            with patch("theme.SETTINGS_PATH", settings_path):
                save_settings(
                    "다크",
                    "ko",
                    {"capa_path": "C:\\tools\\capa.exe", "yara_rules_path": "C:\\rules"},
                )
                settings = load_settings()

        self.assertEqual(settings["capa_path"], "C:\\tools\\capa.exe")
        self.assertEqual(settings["yara_rules_path"], "C:\\rules")

    def test_selected_pipeline_marks_disabled_tools_as_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "sample.exe"
            target.write_bytes(b"hello")
            with patch("local_triage.run_rea_inspection", return_value={"available": True, "checks": {}}):
                result = run_selected_pipeline(target, ["rea"], {}, "")

        stages = {st["name"]: st for st in result["report"]["pipeline"]["stages"]}
        self.assertEqual(stages["decepticon"]["status"], "skipped")
        self.assertEqual(stages["rea"]["status"], "ok")
        self.assertEqual(stages["capa"]["status"], "skipped")
        self.assertEqual(stages["floss"]["status"], "skipped")
        self.assertEqual(stages["yara"]["status"], "skipped")
        self.assertTrue(result["report"]["sha256"])

    def test_selected_pipeline_stops_when_cancelled(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "sample.exe"
            target.write_bytes(b"hello")
            cancel = threading.Event()
            cancel.set()
            result = run_selected_pipeline(target, ["decepticon", "yara"], {}, "", cancel_event=cancel)

        stages = {st["name"]: st for st in result["report"]["pipeline"]["stages"]}
        self.assertTrue(result["report"]["pipeline"]["cancelled"])
        self.assertEqual(stages["decepticon"]["status"], "cancelled")
        self.assertEqual(stages["yara"]["status"], "cancelled")

    def test_llm_payload_compacts_large_capa_and_floss_outputs(self) -> None:
        report = {
            "file": "sample.exe",
            "symbols": {"risk_score": 0},
            "tools": {
                "capa": {"status": "ok", "output": {"rules": {f"rule_{i}": {} for i in range(100)}}},
                "floss": {
                    "status": "ok",
                    "output": {
                        "strings": {
                            "static_strings": [{"string": f"noise_{i}"} for i in range(500)],
                            "decoded_strings": [{"string": "http://evil.example/c2"}],
                        }
                    },
                },
                "yara": {"status": "ok", "output": ["malware_hit sample.exe"]},
            },
        }
        compact = build_llm_triage_payload(report)
        overall = compute_overall_triage_summary(report)
        self.assertEqual(compact["tools"]["capa"]["matched_rules_count"], 100)
        self.assertLessEqual(len(compact["tools"]["capa"]["matched_rules"]), 35)
        self.assertEqual(compact["tools"]["floss"]["decoded"], ["http://evil.example/c2"])
        self.assertEqual(overall["severity"], "high")
        self.assertEqual(overall["yara_matches"], 1)

    def test_export_html_bundle_splits_large_reports_with_navigation(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            out = Path(temp_dir) / "report.html"
            report = {
                "file": "big.exe",
                "sha256": "abc",
                "tools": {
                    "capa": {"status": "ok", "summary": "ok", "output": {"rules": {"r1": {}}}},
                    "floss": {"status": "ok", "summary": "ok", "output": {"strings": {"static_strings": ["A" * 500]}}},
                },
                "pipeline": {"duration_seconds": 1.2, "stages": [{"name": "capa", "status": "ok", "duration_seconds": 1.0, "summary": "ok"}]},
            }
            written = export_html_bundle(out, report, "AI summary", max_bytes=200)
            self.assertGreater(len(written), 1)
            index_text = out.read_text(encoding="utf-8")
            self.assertIn("report_part1.html", index_text)
            self.assertIn("layout-landscape", index_text)
            part1_text = written[1].read_text(encoding="utf-8")
            self.assertIn("report.html", part1_text)

    def test_safe_copy_restores_original_path_and_leaves_no_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            orig_dir = Path(temp_dir) / "orig"
            orig_dir.mkdir()
            target = orig_dir / "sample.exe"
            target.write_bytes(b"MZ" + b"A" * 64)
            seen_targets: list[Path] = []

            def fake_analyze(path: Path) -> dict[str, object]:
                seen_targets.append(path)
                (path.parent / f"{path.name}.viv").write_text("cache", encoding="utf-8")
                return {
                    "file": str(path),
                    "binary": {"format": "PE", "architecture": "x64", "bitness": 64},
                    "packer": {"likely_packed": False, "entropy": 4.1},
                    "symbols": {"risk_score": 0},
                }

            with patch("local_triage.analyze_file", side_effect=fake_analyze):
                res = run_selected_pipeline(target, ["decepticon"], {}, "", use_safe_copy=True)

            self.assertEqual(len(seen_targets), 1)
            self.assertNotEqual(seen_targets[0].parent, orig_dir)
            self.assertEqual(res["report"]["file"], str(target))
            self.assertEqual(res["report"]["analysis_mode"], "safe_copy")
            self.assertEqual([p.name for p in orig_dir.iterdir()], ["sample.exe"])

    def test_guidance_includes_technical_terms_and_plain_three_steps(self) -> None:
        report = {
            "file": "C:\\Downloads\\suspicious.exe",
            "sha256": "abc123",
            "analysis_mode": "safe_copy",
            "packer": {"likely_packed": True, "entropy": 7.9},
            "symbols": {"risk_score": 18},
            "rea": {"available": True, "certificates": {"signed": False}},
            "tools": {"yara": {"status": "ok", "output": ["win_trojan suspicious.exe"]}},
            "pipeline": {"stages": [{"name": "yara", "status": "ok"}]},
        }
        guidance = build_actionable_guidance(report)
        self.assertIn("YARA Match", guidance)
        self.assertIn("Likely Packed / Entropy", guidance)
        self.assertIn("Unsigned Binary", guidance)
        self.assertIn("1. 왜 탐지되었나요?", guidance)
        self.assertIn("2. 어디에 있나요?", guidance)
        self.assertIn("3. 어떻게 대응하나요?", guidance)
        self.assertIn("C:\\Downloads\\suspicious.exe", guidance)
        self.assertIn("최종 판단과 책임은 사용자에게 있습니다", guidance)

    def test_unified_iocs_and_history_and_trusted_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            trust_file = root / "trusted.json"
            hist_file = root / "history.json"

            added = toggle_trusted_hash("DeadBeef", label="my_app.exe", path=trust_file)
            self.assertTrue(added)
            self.assertTrue(is_trusted_hash("deadbeef", path=trust_file))
            removed = toggle_trusted_hash("deadbeef", label="my_app.exe", path=trust_file)
            self.assertFalse(removed)

            for idx in range(12):
                record_recent_history(
                    {"file": f"f{idx}.exe", "sha256": f"hash{idx}", "symbols": {"risk_score": 0}},
                    path=hist_file,
                )
            history = load_recent_history(path=hist_file)
            self.assertEqual(len(history), 10)
            self.assertEqual(history[0]["file"], "f11.exe")

            iocs = extract_unified_iocs({
                "file": "x.exe",
                "sha256": "h1",
                "interesting_strings": {"url": ["https://example.com"]},
                "tools": {"yara": {"status": "ok", "output": ["rule_x"]}},
            })
            self.assertEqual(iocs["urls"], ["https://example.com"])
            self.assertEqual(iocs["yara_matches"], ["rule_x"])
            readiness = inspect_tool_readiness({}, "")
            self.assertIn("decepticon", readiness)
            self.assertIn("yara", readiness)

    def test_trusted_hash_exempts_file_in_folder_audit(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            root = base / "scan"
            root.mkdir()
            sample = root / "tool.py"
            sample.write_text('password = "secret123"\nmaster_key = "abc"\nCreateRemoteThread = 1\n', encoding="utf-8")
            trust_file = base / "trusted.json"

            audit_before = audit_directory(root, trusted_hashes_path=trust_file)
            self.assertEqual(audit_before["app_flagged_count"], 1)
            sha = audit_before["items"][0]["sha256"]

            toggle_trusted_hash(sha, label="tool.py", path=trust_file)
            audit_after = audit_directory(root, trusted_hashes_path=trust_file)
            self.assertEqual(audit_after["app_flagged_count"], 0)
            self.assertEqual(audit_after["items"][0]["flags"], ["신뢰 예외"])

    def test_english_guidance_and_yara_rule_count_in_readiness(self) -> None:
        guidance = build_actionable_guidance(
            {"file": "C:\\x.exe", "sha256": "abc", "tools": {"yara": {"status": "ok", "output": ["hit"]}}},
            lang="en",
        )
        self.assertIn("1. Why was this flagged?", guidance)
        self.assertIn("3. How should I respond?", guidance)
        self.assertIn("Disclaimer:", guidance)

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            yara_exe = root / "yara.exe"
            yara_exe.write_bytes(b"")
            rules = root / "rules"
            rules.mkdir()
            (rules / "a.yar").write_text("rule a { condition: true }", encoding="utf-8")
            (rules / "b.yara").write_text("rule b { condition: true }", encoding="utf-8")
            status = inspect_tool_readiness({"yara": str(yara_exe)}, str(rules))
            self.assertEqual(status["yara"]["status"], "ready")
            self.assertEqual(status["yara"]["rule_count"], "2")


if __name__ == "__main__":
    unittest.main()
