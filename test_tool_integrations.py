from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from local_triage import (
    audit_directory,
    analyze_file,
    AnalysisLimitError,
    diff_folder_audit,
    build_actionable_guidance,
    build_llm_triage_payload,
    compute_overall_triage_summary,
    configure_analysis_repositories,
    discover_tool_executables,
    discover_tool_repositories,
    export_html_bundle,
    extract_unified_iocs,
    _run_extension_tool,
    _run_subprocess_cancellable,
    _read_listening_ports,
    _scan_recent_downloads,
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
from triage_gui import TriageApp


class ExtensionToolTests(unittest.TestCase):
    def test_cancellable_subprocess_drains_large_output(self) -> None:
        result = _run_subprocess_cancellable(
            [sys.executable, "-c", "import sys; sys.stdout.write('x' * 1048576)"],
            timeout=10,
            cancel_event=threading.Event(),
        )
        self.assertEqual(result[0], 0)
        self.assertEqual(len(result[1]), 1048576)
        self.assertEqual(result[3], "")

    def test_cancellable_subprocess_stops_after_cancel(self) -> None:
        event = threading.Event()
        timer = threading.Timer(0.2, event.set)
        timer.start()
        try:
            result = _run_subprocess_cancellable(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                timeout=5,
                cancel_event=event,
            )
        finally:
            timer.cancel()
            timer.join()
        self.assertEqual(result[3], "cancelled")

    def test_safe_copy_rejects_changed_target(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "sample.bin"
            target.write_bytes(b"before")
            import shutil
            copy = shutil.copy2

            def change_then_copy(src: Path, dst: Path) -> str:
                src.write_bytes(b"changed")
                return str(copy(src, dst))

            with patch("local_triage.shutil.copy2", side_effect=change_then_copy):
                with self.assertRaisesRegex(OSError, "changed between"):
                    run_selected_pipeline(target, ["decepticon"], {}, "")

    def test_incomplete_and_size_limited_analysis_are_not_low_risk(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "sample.bin"
            target.write_bytes(b"sample")
            with patch("local_triage.STATIC_ANALYSIS_MAX_BYTES", 1):
                report = run_selected_pipeline(target, ["decepticon"], {}, "")["report"]
            self.assertEqual(report["pipeline"]["stages"][0]["status"], "limited")
            self.assertEqual(compute_overall_triage_summary(report)["severity"], "unknown")
            self.assertIn("검사 미완료", build_actionable_guidance(report))

    def test_large_file_limit_keeps_other_tools_running(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "sample.bin"
            target.write_bytes(b"sample")
            output = {"tools": {"capa": {"status": "ok", "output": {"rules": {}}}}}
            with (
                patch("local_triage.STATIC_ANALYSIS_MAX_BYTES", 1),
                patch("local_triage.run_extension_tools", return_value=output) as run_tools,
            ):
                report = run_selected_pipeline(target, ["decepticon", "capa"], {}, "")["report"]
            run_tools.assert_called_once()
            self.assertEqual(report["pipeline"]["stages"][0]["status"], "limited")
            self.assertEqual(report["tools"]["capa"]["status"], "ok")
            self.assertEqual(len(report["sha256"]), 64)
            self.assertEqual(len(report["sha512"]), 128)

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
                file_path: Path,
                names: list[str],
                paths: dict[str, str],
                rules_path: str,
                progress_callback=None,
                cancel_event=None,
            ) -> dict[str, object]:
                self.assertEqual(file_path.name, target.name)
                self.assertEqual(paths, {})
                self.assertEqual(rules_path, "")
                self.assertIsNone(cancel_event)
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

            def fake_analyze(file_path: Path, **kwargs: object) -> dict[str, str]:
                self.assertIn("cancel_event", kwargs)
                self.assertIn("hash_result", kwargs)
                calls.append("decepticon")
                return {"file": str(file_path)}

            with (
                patch("local_triage.analyze_file", side_effect=fake_analyze),
                patch(
                    "local_triage.run_rea_inspection",
                    side_effect=lambda file_path: calls.append("rea")
                    or {"available": True, "file": str(file_path)},
                ),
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

    def test_extract_pe_core_with_overlay_strips_large_overlay_and_clears_cert_dd(self) -> None:
        import struct
        import local_triage

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            sample = root / "installer.exe"
            pe_off = 0x80
            opt_size = 240  # PE32+
            sec_off = pe_off + 24 + opt_size
            pe_end = sec_off + 40 + 512
            buf = bytearray(pe_end)
            buf[0:2] = b"MZ"
            struct.pack_into("<I", buf, 60, pe_off)
            buf[pe_off : pe_off + 4] = b"PE\x00\x00"
            struct.pack_into("<H", buf, pe_off + 6, 1)
            struct.pack_into("<H", buf, pe_off + 20, opt_size)
            struct.pack_into("<H", buf, pe_off + 24, 0x20B)
            # Security DataDirectory (index 4) pointing into overlay
            cert_dd_off = pe_off + 24 + 112 + 4 * 8
            struct.pack_into("<II", buf, cert_dd_off, pe_end + 100, 4096)
            # One section ending at pe_end
            buf[sec_off : sec_off + 5] = b".text"
            struct.pack_into("<IIII", buf, sec_off + 8, 512, 0x1000, 512, sec_off + 40)
            # Write synthetic >16 MiB file
            overlay_size = 17 * 1024 * 1024
            with sample.open("wb") as handle:
                handle.write(buf)
                handle.write(b"\x00" * overlay_size)

            out_dir = root / "out"
            out_dir.mkdir()
            extracted = local_triage._extract_pe_core_with_overlay(
                sample, pe_end + overlay_size, out_dir
            )
            self.assertIsNotNone(extracted)
            core_path, info = extracted  # type: ignore[misc]
            self.assertEqual(info["pe_core_size_bytes"], pe_end)
            self.assertEqual(info["overlay_size_bytes"], overlay_size)
            core_bytes = core_path.read_bytes()
            self.assertEqual(len(core_bytes), pe_end)
            self.assertEqual(struct.unpack_from("<II", core_bytes, cert_dd_off), (0, 0))

    def test_floss_python_executable_runs_as_module(self) -> None:
        import local_triage

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            py = root / "managed_tools" / "floss_venv" / "Scripts" / "python.exe"
            py.parent.mkdir(parents=True)
            py.write_bytes(b"py")
            target = root / "sample.exe"
            target.write_bytes(b"sample")
            completed = subprocess.CompletedProcess(
                args=[str(py), "-m", "floss"],
                returncode=0,
                stdout=json.dumps({"strings": {"static_strings": [], "decoded_strings": []}}),
                stderr="",
            )
            with (
                patch.object(local_triage, "_BASE_DIR", root),
                patch("local_triage.shutil.which", return_value=None),
                patch.dict(os.environ, {}, clear=True),
                patch("local_triage._tool_version", return_value=("3.2.0", "")),
                patch("local_triage.subprocess.run", return_value=completed) as run,
            ):
                result = _run_extension_tool("floss", target, "", "")

        self.assertEqual(result["status"], "ok")
        self.assertEqual(
            run.call_args[0][0][:3], [str(py.resolve()), "-m", "floss"]
        )

    def test_explain_triage_risk_breaks_down_packer_stub_and_signature_context(self) -> None:
        import local_triage

        report = {
            "file": "C:\\Downloads\\rufus-4.15p.exe",
            "sha256": "abc",
            "packer": {"likely_packed": True, "packer": "UPX", "entropy": 7.98},
            "symbols": {
                "dynamic_code": ["GetProcAddress", "LoadLibraryA", "VirtualProtect"],
                "risk_score": 9,
            },
            "rea": {"available": True, "certificates": {"signed": True, "count": 1}},
            "tools": {
                "capa": {
                    "status": "ok",
                    "output": {
                        "rules": {
                            "packed with UPX": {"meta": {"namespace": "anti-analysis/packer/upx"}},
                            "(internal) packer file limitation": {},
                        }
                    },
                }
            },
        }
        explained = local_triage.explain_triage_risk(report)
        self.assertEqual(explained["risk_score"], 9)
        self.assertTrue(explained["packer_stub_likely"])
        self.assertTrue(explained["capa_packer_limited"])
        self.assertTrue(explained["signed"])
        self.assertEqual(explained["breakdown"][0]["delta"], 9)

        guidance = local_triage.build_actionable_guidance(report, lang="ko")
        self.assertIn("GetProcAddress, LoadLibraryA, VirtualProtect", guidance)
        self.assertIn("CAPA 패킹 제한", guidance)
        self.assertIn("Signed Binary", guidance)
        self.assertIn("개발자 배포 전 보안·오탐 자가 점검", guidance)

    def test_build_developer_release_checklist_flags_hardening_and_av_fp_risks(self) -> None:
        import local_triage

        report = {
            "binary": {"nx": False, "pie": False},
            "packer": {"likely_packed": True, "packer": "UPX", "entropy": 7.9},
            "symbols": {"dynamic_code": ["VirtualProtect"]},
            "interesting_strings": {"secret": ["api_key=123"]},
            "rea": {"available": True, "certificates": {"signed": False}},
        }
        chk = local_triage.build_developer_release_checklist(report)
        self.assertEqual(chk["hardening"]["ASLR (주소 공간 무작위화)"], "disabled")
        self.assertEqual(chk["hardening"]["DEP / NX (데이터 실행 방지)"], "disabled")
        self.assertEqual(chk["hardening"]["디지털 서명 (Authenticode)"], "disabled")
        self.assertGreaterEqual(len(chk["av_fp_risks"]), 4)
        self.assertIn("/DYNAMICBASE", chk["formatted_text"])
        self.assertIn("UPX", chk["formatted_text"])

    def test_cli_dev_check_prints_checklist_instead_of_raw_json(self) -> None:
        import io
        import sys
        import local_triage

        with tempfile.TemporaryDirectory() as temp_dir:
            sample = Path(temp_dir) / "sample.exe"
            sample.write_bytes(b"hello")
            fake_analysis = {
                "report": {
                    "file": str(sample),
                    "binary": {"nx": True, "pie": True},
                    "packer": {"likely_packed": False},
                    "symbols": {"dynamic_code": [], "risk_score": 0},
                    "interesting_strings": {},
                },
                "rea": {"available": False},
            }
            stdout = io.StringIO()
            with (
                patch.object(sys, "argv", ["local_triage.py", str(sample), "--tools", "decepticon", "--dev-check"]),
                patch("local_triage.run_selected_pipeline", return_value=fake_analysis),
                patch.object(sys, "stdout", stdout),
            ):
                rc = local_triage.main()
        self.assertEqual(rc, 0)
        out = stdout.getvalue()
        self.assertIn("개발자 배포 전 보안·오탐 자가 점검", out)
        self.assertNotIn('"binary": {', out)

    def test_inspect_ai_model_file_detects_pickle_rce_and_validates_safetensors_gguf(self) -> None:
        import struct
        import zipfile
        import local_triage

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)

            # 1) Valid safetensors header
            st_path = root / "model.safetensors"
            header_bytes = json.dumps({"__metadata__": {"format": "pt"}, "w": {"dtype": "F16", "shape": [2, 2], "data_offsets": [0, 8]}}).encode("utf-8")
            st_path.write_bytes(struct.pack("<Q", len(header_bytes)) + header_bytes + b"\x00" * 8)
            st_res = local_triage.inspect_ai_model_file(st_path)
            self.assertEqual(st_res["format"], "safetensors")
            self.assertTrue(st_res["safe_to_load"])
            self.assertEqual(st_res["risk_level"], "low")

            # 2) Valid GGUF header
            gguf_path = root / "model.gguf"
            gguf_path.write_bytes(b"GGUF" + struct.pack("<IQQ", 3, 10, 5) + b"\x00" * 32)
            gguf_res = local_triage.inspect_ai_model_file(gguf_path)
            self.assertEqual(gguf_res["format"], "gguf")
            self.assertTrue(gguf_res["safe_to_load"])

            # 3) Malicious PyTorch zip containing os.system pickle opcode (never executed)
            pt_path = root / "evil.pt"
            malicious_pkl = b"\x80\x02cos\nsystem\nq\x00X\x04\x00\x00\x00calcq\x01\x85q\x02Rq\x03."
            with zipfile.ZipFile(pt_path, "w") as zf:
                zf.writestr("archive/data.pkl", malicious_pkl)
            pt_res = local_triage.inspect_ai_model_file(pt_path)
            self.assertEqual(pt_res["format"], "pytorch_zip_pickle")
            self.assertFalse(pt_res["safe_to_load"])
            self.assertEqual(pt_res["risk_level"], "high")
            self.assertTrue(any(d["target"] == "os.system" for d in pt_res["dangerous_opcodes"]))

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

            def fake_analyze(path: Path, **kwargs: object) -> dict[str, object]:
                self.assertIn("cancel_event", kwargs)
                self.assertIn("hash_result", kwargs)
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


class ReviewRegressionTests(unittest.TestCase):
    def test_custom_limit_allows_file_above_default(self) -> None:
        mib = 1024 * 1024
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "large.bin"
            with target.open("wb") as stream:
                stream.truncate(64 * mib + 1)
            with patch("local_triage.analyze_file", return_value={"symbols": {}}) as analyze:
                default = run_selected_pipeline(target, ["decepticon"], {}, "", use_safe_copy=False)["report"]
                custom = run_selected_pipeline(
                    target, ["decepticon"], {}, "", use_safe_copy=False, max_analysis_bytes=65 * mib
                )["report"]
            self.assertEqual(default["pipeline"]["stages"][0]["status"], "limited")
            self.assertEqual(custom["pipeline"]["stages"][0]["status"], "ok")
            self.assertEqual(analyze.call_args.kwargs["max_analysis_bytes"], 65 * mib)

    def test_custom_limit_applies_to_direct_and_folder_analysis(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            target = root / "sample.py"
            target.write_bytes(b"a = 1\n")
            with self.assertRaises(AnalysisLimitError):
                analyze_file(target, max_analysis_bytes=5)
            self.assertEqual(analyze_file(target, max_analysis_bytes=6)["size_bytes"], 6)
            self.assertTrue(audit_directory(root, max_analysis_bytes=5)["incomplete"])
            self.assertFalse(audit_directory(root, max_analysis_bytes=6)["incomplete"])
            for value in (0, -1, True):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    audit_directory(root, max_analysis_bytes=value)

    def test_custom_limit_setting_is_saved_and_cancel_preserves_it(self) -> None:
        app = MagicMock()
        app._static_analysis_limit_mib = 64
        app._t.side_effect = lambda key: {
            "static_limit_title": "limit",
            "static_limit_prompt": "prompt",
            "static_limit_button": "Decepticon {size} MiB",
            "static_limit_saved": "{size} MiB",
        }[key]
        with patch("triage_gui.simpledialog.askinteger", return_value=256) as ask:
            TriageApp._set_static_analysis_limit(app)
        self.assertEqual(ask.call_args.kwargs["minvalue"], 1)
        self.assertEqual(app._static_analysis_limit_mib, 256)
        app._persist_settings.assert_called_once()
        with patch("triage_gui.simpledialog.askinteger", return_value=None):
            TriageApp._set_static_analysis_limit(app)
        self.assertEqual(app._static_analysis_limit_mib, 256)
        app._persist_settings.assert_called_once()

        app.tool_path_vars = {name: MagicMock() for name in ("capa", "floss", "yara")}
        for variable in app.tool_path_vars.values():
            variable.get.return_value = ""
        for name in ("yara_rules_path_var", "tool_search_root_var", "llm_url_var", "model_var"):
            getattr(app, name).get.return_value = ""
        app.llm_unlimited_var.get.return_value = True
        app.tool_enabled_vars = {}
        app.tool_repo_dirs = {}
        settings = TriageApp._tool_settings(app)
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch("theme.SETTINGS_PATH", Path(temp_dir) / "settings.json"):
                save_settings("다크", "ko", settings)
                self.assertEqual(load_settings()["decepticon_limit_mib"], 256)
                self.assertTrue(load_settings()["llm_unlimited"])

    def test_pc_downloads_respect_custom_limit(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            downloads = Path(temp_dir) / "Downloads"
            downloads.mkdir()
            (downloads / "setup.exe").write_bytes(b"xx")
            with patch("local_triage.Path.home", return_value=Path(temp_dir)):
                rows = _scan_recent_downloads(max_analysis_bytes=1)
            self.assertIn("Decepticon 제한", rows[0]["flags"][0])

    def test_folder_errors_and_limit_are_incomplete_and_not_comparable(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "a.py").write_text("a = 1", encoding="utf-8")
            (root / "b.py").write_text("b = 2", encoding="utf-8")
            with patch("local_triage.analyze_file", side_effect=OSError("access denied")):
                failed = audit_directory(root)
            self.assertTrue(failed["incomplete"])
            self.assertEqual(len(failed["errors"]), 2)
            self.assertIn("access denied", failed["errors"][0]["error"])
            self.assertNotIn("Clean Audit", build_actionable_guidance(failed, lang="en"))

            limited = audit_directory(root, max_files=1)
            self.assertTrue(limited["incomplete"])
            self.assertTrue(limited["truncated"])
            baseline = root / "baseline.json"
            baseline.write_text(json.dumps({"items": []}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "incomplete"):
                diff_folder_audit(limited, baseline)
            baseline.write_text(json.dumps({"items": [], "incomplete": True}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "incomplete"):
                diff_folder_audit({"items": []}, baseline)

    def test_incomplete_folder_history_has_no_recheck_snapshot(self) -> None:
        app = MagicMock()
        app._language.return_value = "ko"
        audit = {"root": "folder", "items": [], "incomplete": True, "truncated": True, "errors": []}
        with patch("triage_gui.record_hash_check") as record:
            TriageApp._record_folder_audit_history(app, audit)
        entry = record.call_args.args[0]
        self.assertIsNone(entry["snapshot"])
        self.assertTrue(entry["result"]["incomplete"])

    def test_watch_processes_all_new_files_including_when_busy(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            first, second, third = (root / name for name in ("a.exe", "b.exe", "c.exe"))
            first.touch()
            second.touch()
            app = MagicMock()
            app._watch_active = True
            app._watch_dir = root
            app._watch_seen = set()
            app._busy = False
            TriageApp._poll_watch_dir(app)
            self.assertEqual(len(app._watch_seen), 1)
            app._busy = True
            third.touch()
            TriageApp._poll_watch_dir(app)
            self.assertEqual(len(app._watch_seen), 1)
            app._busy = False
            TriageApp._poll_watch_dir(app)
            TriageApp._poll_watch_dir(app)
            targets = {call.args[0] for call in app._check_watched_target.call_args_list}
            self.assertEqual(targets, {first, second, third})

    def test_port_errors_are_not_reported_as_empty_results(self) -> None:
        with patch("local_triage.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess([], 1, "", "access denied")
            with self.assertRaisesRegex(OSError, "access denied"):
                _read_listening_ports()
            run.return_value = subprocess.CompletedProcess([], 0, "not json", "")
            with self.assertRaisesRegex(OSError, "parse"):
                _read_listening_ports()
            run.return_value = subprocess.CompletedProcess([], 0, "", "")
            self.assertEqual(_read_listening_ports(), [])

    def test_unscanned_download_is_not_labeled_clean(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            downloads = Path(temp_dir) / "Downloads"
            downloads.mkdir()
            (downloads / "setup.msi").write_bytes(b"test")
            with patch("local_triage.Path.home", return_value=Path(temp_dir)):
                rows = _scan_recent_downloads()
            self.assertIn("미검사", rows[0]["flags"][0])
            self.assertFalse(rows[0]["sha256"])

    def test_pc_busy_disables_stop(self) -> None:
        app = MagicMock()
        TriageApp._set_busy(app, True, cancellable=False)
        app.btn_stop.set_enabled.assert_called_with(False)
        app.btn_stop_tools.set_enabled.assert_called_with(False)

    def test_hash_reports_restore_to_their_own_views(self) -> None:
        for report, renderer in (
            ({"format": "static-triage-hash-baseline"}, "_render_hash_baseline"),
            ({"kind": "file_integrity_comparison"}, "_render_hash_comparison"),
            ({"kind": "file_integrity_external_hash"}, "_render_external_hash_result"),
        ):
            with self.subTest(report=report):
                app = MagicMock()
                TriageApp._restore_report_view(app, report, "", source_path=Path("saved.json"))
                getattr(app, renderer).assert_called_once()
                app._render_results.assert_not_called()

    def test_old_sha256_baseline_renders_without_new_fields(self) -> None:
        app = MagicMock()
        baseline = {
            "root": "sample", "target_type": "file", "scanned_count": 1,
            "files": {".": {"size_bytes": 1, "sha256": "abc"}},
        }
        TriageApp._render_hash_baseline(app, baseline, Path("baseline.json"))
        text = app._set_text.call_args_list[0].args[1]
        self.assertIn("SHA-256: abc", text)
        self.assertNotIn("SHA-512:", text)

    def test_tool_displays_and_iocs_are_not_truncated(self) -> None:
        import local_triage

        capa_rules = {f"capa_rule_{i}": {} for i in range(65)}
        capa_text = local_triage.format_extension_tool_display(
            "capa", {"status": "ok", "output": {"rules": capa_rules}}
        )
        self.assertIn("capa_rule_64", capa_text)
        self.assertNotIn("... 외", capa_text)

        yara_hits = [f"yara_hit_{i}" for i in range(65)]
        yara_text = local_triage.format_extension_tool_display(
            "yara", {"status": "ok", "output": yara_hits}
        )
        self.assertIn("yara_hit_64", yara_text)

        long_str = "https://example.com/" + ("x" * 200)
        floss_decoded = [{"string": f"dec_{i}"} for i in range(40)] + [{"string": long_str}]
        floss_text = local_triage.format_extension_tool_display(
            "floss", {"status": "ok", "output": {"strings": {"decoded_strings": floss_decoded}}}
        )
        self.assertIn("dec_39", floss_text)
        self.assertIn(long_str, floss_text)

        iocs = local_triage.extract_unified_iocs({
            "file": "a.exe",
            "sha256": "deadbeef",
            "interesting_strings": {
                "url": [f"https://u{i}.example" for i in range(45)],
                "ip": [f"10.0.0.{i}" for i in range(45)],
                "email": [f"u{i}@example.com" for i in range(30)],
            },
            "tools": {
                "capa": {"status": "ok", "output": {"rules": capa_rules}},
                "yara": {"status": "ok", "output": yara_hits},
                "floss": {"status": "ok", "output": {"strings": {"decoded_strings": floss_decoded}}},
            },
        })
        self.assertEqual(len(iocs["urls"]), 45)
        self.assertEqual(len(iocs["ips"]), 45)
        self.assertEqual(len(iocs["emails"]), 30)
        self.assertEqual(len(iocs["capa_rules"]), 65)
        self.assertEqual(len(iocs["yara_matches"]), 65)
        self.assertIn(long_str, iocs["floss_strings"])

    def test_split_html_bundle_includes_global_search_and_line_anchors(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            out = Path(temp_dir) / "report.html"
            report = {
                "file": "big.exe",
                "sha256": "abc123",
                "tools": {
                    "capa": {"status": "ok", "summary": "ok", "output": {"rules": {"needle_rule_xyz": {}}}},
                },
                "pipeline": {"duration_seconds": 1.0, "stages": []},
            }
            written = export_html_bundle(out, report, "AI summary", max_bytes=200)
            self.assertGreater(len(written), 2)
            index_html = out.read_text(encoding="utf-8")
            self.assertIn("id='gSearch'", index_html)
            self.assertIn("needle_rule_xyz", index_html)
            part2_html = written[2].read_text(encoding="utf-8")
            self.assertIn("id='line-", part2_html)

    def test_hash_comparison_html_bundle_splits_and_indexes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            out = Path(temp_dir) / "cmp.html"
            report = {
                "kind": "file_integrity_comparison",
                "root": "C:/sample",
                "baseline_file": "base.json",
                "algorithm": "SHA-256",
                "comparison_mode": "full",
                "scanned_count": 250,
                "unchanged_count": 250,
                "modified": [],
                "added": [],
                "removed": [],
                "unchanged_files": [f"sub/item_{i:03d}.bin" for i in range(250)],
                "reused_files": [],
            }
            written = export_html_bundle(
                out, report, "", max_bytes=200, max_folder_items=100
            )
            self.assertGreater(len(written), 2)
            index_html = out.read_text(encoding="utf-8")
            self.assertIn("sub/item_249.bin", index_html)

    def test_build_web_preview_creates_html_file(self) -> None:
        from gui_result_viewer import build_web_preview

        path = build_web_preview({"file": "x.exe", "sha256": "00"}, "summary")
        self.assertTrue(path.is_file())
        self.assertIn("x.exe", path.read_text(encoding="utf-8"))

    def test_html_report_compacts_oversized_capa_raw_json(self) -> None:
        huge_matches = {f"addr_{i}": {"success": True, "children": ["x" * 200]} for i in range(600)}
        report = {
            "file": "installer.exe",
            "sha256": "b" * 64,
            "tools": {
                "capa": {
                    "status": "ok",
                    "duration_seconds": 12.3,
                    "summary": "Completed; 1 capability rule(s) matched.",
                    "output": {
                        "rules": {
                            "create process on Windows": {
                                "meta": {"namespace": "host-interaction/process/create"},
                                "matches": huge_matches,
                            }
                        }
                    },
                }
            },
            "pipeline": {"stages": [], "order": ["capa"]},
        }
        html_out = render_html_report(report, "AI summary", lang="ko")
        self.assertIn("create process on Windows", html_out)
        self.assertIn("웹 열람 최적화", html_out)
        self.assertLess(len(html_out.encode("utf-8")), 100 * 1024)

    def test_export_html_bundle_always_splits_even_small_reports(self) -> None:
        report = {
            "file": "small.exe",
            "sha256": "c" * 64,
            "tools": {
                "capa": {"status": "ok", "duration_seconds": 0.1, "output": {"rules": {"r1": {}}}},
                "yara": {"status": "ok", "duration_seconds": 0.1, "output": []},
            },
            "pipeline": {"stages": [], "order": ["capa", "yara"]},
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            out = Path(temp_dir) / "report.html"
            written = export_html_bundle(
                out, report, "AI summary", lang="ko", always_split=True
            )
            self.assertEqual(len(written), 4)
            self.assertEqual(written[0], out)
            for path in written:
                self.assertTrue(path.is_file())

    def test_markdown_report_compacts_oversized_capa_raw_json(self) -> None:
        from local_triage import render_markdown_report

        huge_matches = {f"addr_{i}": {"success": True, "children": ["x" * 200]} for i in range(600)}
        report = {
            "file": "installer.exe",
            "sha256": "d" * 64,
            "tools": {
                "capa": {
                    "status": "ok",
                    "duration_seconds": 5.0,
                    "summary": "Completed; 1 capability rule(s) matched.",
                    "output": {
                        "rules": {
                            "create process on Windows": {
                                "meta": {"namespace": "host-interaction/process/create"},
                                "matches": huge_matches,
                            }
                        }
                    },
                }
            },
            "pipeline": {"stages": [], "order": ["capa"]},
        }
        md_out = render_markdown_report(report, "AI summary", lang="ko")
        self.assertIn("create process on Windows", md_out)
        self.assertLess(len(md_out.encode("utf-8")), 32 * 1024)

    def test_guidance_distinguishes_lightweight_skipped_and_overlay_yara(self) -> None:
        from local_triage import build_actionable_guidance

        report = {
            "file": "Hermes-setup.exe",
            "sha256": "e" * 64,
            "symbols": {"risk_score": 19},
            "packer": {"likely_packed": True, "entropy": 7.5},
            "pe_overlay": {
                "original_size_bytes": 1024 * 1024 * 1024,
                "pe_core_size_bytes": 946176,
                "overlay_size_bytes": 1024 * 1024 * 1024 - 946176,
            },
            "tools": {
                "capa": {"status": "skipped"},
                "floss": {"status": "skipped"},
                "yara": {"status": "skipped"},
            },
            "pipeline": {
                "order": ["decepticon", "rea", "capa", "floss", "yara"],
                "stages": [
                    {"name": "decepticon", "status": "ok"},
                    {"name": "rea", "status": "ok"},
                    {"name": "capa", "status": "skipped"},
                    {"name": "floss", "status": "skipped"},
                    {"name": "yara", "status": "skipped"},
                ],
            },
        }
        guidance = build_actionable_guidance(report, lang="ko")
        self.assertIn("경량 모드 — 선택 검사 생략", guidance)
        self.assertNotIn("[검사 미완료]", guidance)
        self.assertIn("YARA는 실행되지 않음", guidance)
        self.assertNotIn("YARA·해시·서명을 검증", guidance)
        self.assertIn("[검토 권장]", guidance)
        self.assertNotIn("[실행 금지]", guidance)

    def test_explain_triage_risk_overlay_uses_actual_ran_tools_and_ioc_filter(self) -> None:
        from local_triage import _filter_interesting_string, explain_triage_risk

        report = {
            "file": "Hermes-setup.exe",
            "symbols": {"risk_score": 19},
            "pe_overlay": {
                "original_size_bytes": 1000 * 1024 * 1024,
                "pe_core_size_bytes": 946176,
                "overlay_size_bytes": 999 * 1024 * 1024,
            },
            "pipeline": {
                "stages": [
                    {"name": "decepticon", "status": "ok"},
                    {"name": "rea", "status": "ok"},
                    {"name": "capa", "status": "skipped"},
                    {"name": "floss", "status": "skipped"},
                    {"name": "yara", "status": "skipped"},
                ]
            },
        }
        exp = explain_triage_risk(report, lang="ko")
        notes = "\n".join(exp["context_notes"])
        self.assertIn("Decepticon·REA를 수행하고", notes)
        self.assertNotIn("CAPA·FLOSS", notes)
        self.assertIn("전체 파일로 해시·서명을 검증", notes)
        self.assertNotIn("YARA·해시·서명", notes)

        self.assertIsNone(_filter_interesting_string("url", '<dpiAware xmlns="http://schemas.microsoft.com">true</dpiAware>'))
        self.assertEqual(_filter_interesting_string("url", "https://example.com/setup.exe"), "https://example.com/setup.exe")
        self.assertIsNone(_filter_interesting_string("ip", 'version="1.0.0.0"'))
        self.assertIsNone(_filter_interesting_string("ip", "1.0.0.0"))
        self.assertEqual(_filter_interesting_string("ip", "8.8.8.8"), "8.8.8.8")
        self.assertIsNone(_filter_interesting_string("email", "TList`1.Pack@System.Generics"))
        self.assertEqual(_filter_interesting_string("email", "security@example.com"), "security@example.com")

    def test_extract_archive_zip_and_verified_publisher_trust_and_llm_streaming(self) -> None:
        import zipfile
        from unittest.mock import MagicMock, patch
        from local_triage import (
            extract_archive_for_inspection,
            extract_verified_authenticode_thumbprint,
            is_trusted_publisher,
            query_local_llm,
            toggle_trusted_publisher,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            zpath = root / "bundle.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("app/main.py", "print('ok')\n")
                zf.writestr("../escape.txt", "blocked")

            out_dir = root / "extracted"
            res = extract_archive_for_inspection(zpath, dest_dir=out_dir)
            self.assertEqual(res["status"], "ok")
            self.assertEqual(res["extracted_files"], 1)
            self.assertTrue((out_dir / "app" / "main.py").is_file())
            self.assertFalse((root / "escape.txt").exists())

            pub_path = root / "trusted_publishers.json"
            signed_report = {
                "rea": {
                    "checks": {
                        "inspect-pe-certificates": {
                            "authenticode_verified": True,
                            "certificates": [{"Thumbprint": "ab12cd", "Subject": "CN=Trusted Corp"}],
                        }
                    }
                }
            }
            thumb, subj = extract_verified_authenticode_thumbprint(signed_report)
            self.assertEqual(thumb, "AB12CD")
            self.assertEqual(subj, "CN=Trusted Corp")
            self.assertFalse(is_trusted_publisher(signed_report, path=pub_path))
            self.assertTrue(toggle_trusted_publisher(thumb, subject=subj, path=pub_path))
            self.assertTrue(is_trusted_publisher(signed_report, path=pub_path))
            self.assertFalse(toggle_trusted_publisher(thumb, subject=subj, path=pub_path))

        sse_lines = [
            b'data: {"choices":[{"delta":{"content":"Hello "}}]}\n',
            b'data: {"choices":[{"delta":{"content":"world"}}]}\n',
            b"data: [DONE]\n",
        ]
        resp = MagicMock()
        resp.__enter__.return_value = resp
        resp.__exit__.return_value = False
        resp.headers = {"Content-Type": "text/event-stream"}
        resp.__iter__.return_value = iter(sse_lines)
        chunks: list[str] = []
        with patch("local_triage.urllib.request.urlopen", return_value=resp):
            out_txt = query_local_llm(
                {"file": "a.exe", "size_bytes": 10},
                base_url="http://127.0.0.1:8038/v1",
                model="test",
                on_chunk=chunks.append,
            )
        self.assertEqual(out_txt, "Hello world")
        self.assertEqual(chunks, ["Hello ", "world"])

    def test_folder_audit_separates_small_plain_py_info_and_checks_release_files(self) -> None:
        from local_triage import audit_directory, build_actionable_guidance

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "LICENSE").write_text("MIT", encoding="utf-8")
            (root / "requirements.txt").write_text("pytest\n", encoding="utf-8")
            (root / "module.py").write_text("# comment\n" * 350, encoding="utf-8")  # ~3.5 KB, risk 0

            audit = audit_directory(root)
            self.assertEqual(audit["app_scanned_count"], 1)
            self.assertEqual(audit["app_flagged_count"], 0)
            self.assertEqual(audit["app_info_count"], 1)
            self.assertEqual(audit["app_items"][0]["flags"], ["참고_평문_PY"])
            self.assertTrue(audit["release_checks"]["has_license"])
            self.assertTrue(audit["release_checks"]["has_dependency_manifest"])

            guidance = build_actionable_guidance(audit, lang="ko")
            self.assertIn("Clean Audit", guidance)
            self.assertIn("참고용 평문 .py 1건 제외", guidance)
            self.assertIn("라이선스 파일(있음) · 의존성 명세(있음)", guidance)

    def test_folder_audit_incomplete_zero_scanned_provides_actionable_steps(self) -> None:
        from local_triage import build_actionable_guidance

        audit = {
            "root": r"D:\hermes-agent",
            "scanned_count": 0,
            "flagged_count": 0,
            "app_scanned_count": 0,
            "app_flagged_count": 0,
            "incomplete": True,
            "truncated": False,
            "errors": [{"path": "setup.exe", "error": "exceeds 64 MiB limit"}],
            "release_checks": {"has_license": False, "has_dependency_manifest": False},
            "app_items": [],
            "items": [],
        }
        guidance = build_actionable_guidance(audit, lang="ko")
        self.assertIn("0개 스캔 기준(미검사 포함)", guidance)
        self.assertIn("1) [용량 상한 초과]", guidance)
        self.assertIn("2) [대용량 설치기]", guidance)

    def test_folder_audit_separates_test_files_from_prod_app_flagged_count(self) -> None:
        from local_triage import audit_directory

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "app.py").write_text("print('ok')\n", encoding="utf-8")
            val_dir = root / "validation"
            val_dir.mkdir()
            (val_dir / "test_secret.py").write_text(
                'api_key = "sk-12345678901234567890"\n',
                encoding="utf-8",
            )

            audit = audit_directory(root)
            self.assertEqual(audit["app_scanned_count"], 1)
            self.assertEqual(audit["app_flagged_count"], 0)
            self.assertEqual(audit["test_scanned_count"], 1)
            self.assertEqual(audit["test_flagged_count"], 1)

    def test_folder_audit_separates_model_meta_json_and_hashes_oversized_binary(self) -> None:
        from local_triage import audit_directory

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "tokenizer.json").write_text('{"url": "https://huggingface.co"}', encoding="utf-8")
            (root / "model.bin").write_bytes(b"\x00" * 2048)

            audit = audit_directory(root, max_analysis_bytes=1024)
            self.assertEqual(audit["app_scanned_count"], 1)
            self.assertEqual(audit["app_flagged_count"], 0)
            self.assertEqual(audit["app_info_count"], 1)
            self.assertEqual(audit["app_items"][0]["flags"], ["참고_모델_메타"])
            self.assertTrue(audit["incomplete"])
            self.assertEqual(len(audit["errors"]), 1)
            self.assertEqual(audit["errors"][0]["path"], "model.bin")
            self.assertEqual(audit["errors"][0]["size_bytes"], 2048)
            self.assertEqual(len(audit["errors"][0]["sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
