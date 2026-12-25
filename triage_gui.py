"""Decepticon 보조 정적 분석 GUI (1024x768 호환, 순수 Python 3.12 + tkinter).

Docker 없이 Decepticon의 정적 리버싱 모듈(binary/packer/strings/symbols)과
로컬 LLM(Qwen4-35B-A3B @ llama-server)을 결합해 의심 파일을 트리아지합니다.
"""

from __future__ import annotations

from datetime import datetime
import json
import logging
import os
import queue
import shutil
import subprocess
import sys
import threading
import tkinter as tk
import uuid
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import Callable

APP_VERSION = "0.6.1"

from i18n import (
    SUPPORTED_LANGUAGES,
    button_help_text,
    expert_unlimited_label,
    theme_label,
    tr,
)
from gui_result_viewer import (
    CHUNK_SIZE,
    CHUNK_THRESHOLD,
    build_web_preview,
    find_text_matches,
    focus_match,
    open_in_browser,
)
from hash_integrity.render import comparison_status, format_comparison
from local_triage import (
    ALL_PIPELINE_TOOLS,
    ANALYSIS_REPOSITORY_NAMES,
    STATIC_ANALYSIS_MAX_BYTES,
    audit_directory,
    build_file_hash_history_entry,
    build_actionable_guidance,
    compare_hash_baseline,
    compare_hash_snapshots,
    compute_overall_triage_summary,
    configure_analysis_repositories,
    create_hash_baseline,
    diff_folder_audit,
    diff_pc_baseline,
    discover_tool_executables,
    discover_tool_repositories,
    export_html_bundle,
    extract_archive_for_inspection,
    extract_verified_authenticode_thumbprint,
    fetch_llm_models,
    format_extension_tool_display,
    format_unified_iocs_text,
    inspect_local_pc,
    inspect_tool_readiness,
    is_trusted_hash,
    is_trusted_publisher,
    load_hash_baseline,
    load_hash_check_history,
    load_recent_history,
    normalize_hash,
    query_folder_audit_llm,
    query_local_llm,
    query_pc_audit_llm,
    record_recent_history,
    record_hash_check,
    render_markdown_report,
    run_selected_pipeline,
    save_pc_baseline,
    verify_external_hash,
    toggle_trusted_hash,
    toggle_trusted_publisher,
    write_atomic_bytes,
    _hash_file_digests,
)
from stage_status import (
    format_pipeline_display,
    format_pipeline_status_line,
)
from theme import (
    FONT_BOLD,
    FONT_MONO,
    FONT_TITLE,
    FONT_UI,
    THEMES,
    RoundedButton,
    apply_ttk_theme,
    load_settings,
    save_settings,
)
from tk_hover_help import TkHoverHelp
from web_export_license import activate_web_export, is_web_export_licensed

MODEL_PRESETS: list[str] = []


def _setup_logging() -> logging.Logger:
    base_dir = (
        Path(sys.executable).resolve().parent
        if getattr(sys, "frozen", False)
        else Path(__file__).resolve().parent
    )
    log_dir = base_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / f"app_{datetime.now().strftime('%Y%m%d')}.log"
    logger = logging.getLogger("DecepticonTriageGUI")
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(fh)
    return logger


_LOG = _setup_logging()


class TriageApp:
    _LOW_SPEC_CAPA_TIMEOUT_SECONDS = 180
    _LOW_SPEC_TOOL_TIMEOUT_SECONDS = 180
    _LOW_SPEC_LLM_TIMEOUT_SECONDS = 120
    _LOW_SPEC_LIMIT_MIB = STATIC_ANALYSIS_MAX_BYTES // (1024 * 1024)
    _LOW_SPEC_TOOLS = frozenset({"decepticon", "rea"})

    def __init__(self, root: tk.Tk, initial_file: str = "") -> None:
        self.root = root
        saved = load_settings()
        self.lang = saved.get("lang", "ko")
        saved_limit = saved.get("decepticon_limit_mib", self._LOW_SPEC_LIMIT_MIB)
        invalid_limit = isinstance(saved_limit, bool) or not isinstance(saved_limit, int) or saved_limit < 0
        self._static_analysis_limit_mib = (
            self._LOW_SPEC_LIMIT_MIB if invalid_limit else saved_limit
        )
        self._capa_timeout_seconds = self._parse_non_negative_int(
            saved.get("capa_timeout_seconds"), self._LOW_SPEC_CAPA_TIMEOUT_SECONDS
        )
        self._tool_timeout_seconds = self._parse_non_negative_int(
            saved.get("tool_timeout_seconds"), self._LOW_SPEC_TOOL_TIMEOUT_SECONDS
        )
        self._llm_timeout_seconds = self._parse_non_negative_int(
            saved.get("llm_timeout_seconds"), self._LOW_SPEC_LLM_TIMEOUT_SECONDS
        )
        self.capa_timeout_var = tk.StringVar(value=str(self._capa_timeout_seconds))
        self.tool_timeout_var = tk.StringVar(value=str(self._tool_timeout_seconds))
        self.llm_timeout_var = tk.StringVar(value=str(self._llm_timeout_seconds))
        self.static_limit_var = tk.StringVar(value=str(self._static_analysis_limit_mib))
        self.tool_path_vars = {
            name: tk.StringVar(value=saved.get(f"{name}_path", ""))
            for name in ("capa", "floss", "yara")
        }
        self.yara_rules_path_var = tk.StringVar(value=saved.get("yara_rules_path", ""))
        self.tool_search_root_var = tk.StringVar(value=saved.get("tool_search_root", ""))
        saved_enabled = saved.get("tool_enabled")
        if not isinstance(saved_enabled, dict):
            saved_enabled = {}
        self.tool_enabled_vars = {
            name: tk.BooleanVar(
                value=bool(saved_enabled.get(name, name in self._LOW_SPEC_TOOLS))
            )
            for name in ALL_PIPELINE_TOOLS
        }
        self.tool_repo_dirs: dict[str, str] = {}
        for name in ("decepticon", "rea", "capa", "floss", "yara"):
            saved_path = saved.get(f"{name}_repo_dir", "")
            if saved_path and Path(saved_path).is_dir():
                self.tool_repo_dirs[name] = str(Path(saved_path).resolve())
        self.tool_repo_dirs.update(discover_tool_repositories())
        configure_analysis_repositories(self.tool_repo_dirs)
        self.tool_repo_status_var = tk.StringVar(value=self._format_repository_status())
        for name, executable in discover_tool_executables(
            None, self.tool_repo_dirs
        ).items():
            if not self.tool_path_vars[name].get().strip():
                self.tool_path_vars[name].set(executable)

        self.theme_name = saved.get("theme", "다크")
        if self.theme_name not in THEMES:
            self.theme_name = "다크"
        self.colors = THEMES[self.theme_name]
        self._fullscreen = False
        self._pre_fs_geom = "1000x710"

        self.root.title(f"{tr(self.lang, 'title')} v{APP_VERSION}")
        self.root.geometry("1000x710")
        self.root.minsize(880, 620)

        self.file_var = tk.StringVar(value=initial_file)
        self.llm_url_var = tk.StringVar(
            value=str(saved.get("llm_url") or "http://127.0.0.1:11434/v1")
        )
        self.model_var = tk.StringVar(value=str(saved.get("llm_model") or ""))
        self.llm_unlimited_var = tk.BooleanVar(
            value=bool(saved.get("llm_unlimited", False))
        )
        self.respect_gitignore_var = tk.BooleanVar(value=True)
        self.source_only_var = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(value=tr(self.lang, "status_ready"))

        self._available_models: list[str] = []
        self._active_help_widget: tk.Widget | None = None
        self._pinned_help_widget: tk.Widget | None = None
        self._pinned_help_tab: tuple[ttk.Notebook, str] | None = None
        self.help_var = tk.StringVar()
        self._full_help_text = ""
        self._last_report: dict | None = None
        self._last_ai_text: str = ""
        self._last_ai_notice_key: str | None = None
        self._last_rea_data: dict | None = None
        self._last_folder_text: str = ""
        self._busy = False
        self._cancel_event: threading.Event | None = None
        self._active_hash_comparison: threading.Event | None = None
        self._closing_after_hash = False
        self._paths_visible = False
        self._watch_active = False
        self._watch_dir: Path | None = None
        self._watch_seen: set[str] = set()
        self._llm_ok = False
        self._llm_count = 0
        self._model_menu_loading = False
        self._active_nav = "file"
        self._nav_buttons: dict[str, RoundedButton] = {}
        self._sub_panels: dict[str, tk.Frame] = {}

        self._panel_widgets: list[tuple[tk.Widget, str]] = []
        self._text_widgets: list[tk.Text] = []
        self._pending_tab_texts: dict[tk.Text, str | Callable[[], str]] = {}
        self._text_gen: dict[tk.Text, int] = {}
        self._text_contents: dict[tk.Text, str] = {}
        self._generating_texts: set[tk.Text] = set()
        self._loading_texts: set[tk.Text] = set()
        self._search_matches: list[tuple[str, str]] = []
        self._search_index: int = -1
        self._tab_frames: list[tk.Frame] = []
        self._buttons_by_parent: list[tuple[RoundedButton, str]] = []
        self._labels_fg: list[tuple[tk.Label, str, str]] = []
        self._entries: list[tk.Entry] = []
        self._checks: list[tk.Checkbutton] = []

        self.root.bind("<F11>", lambda _e: self._toggle_fullscreen())
        self.root.bind("<Escape>", lambda _e: self._exit_fullscreen())
        self.root.bind("<Control-f>", lambda _e: self._focus_result_search())
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self.tool_readiness_var = tk.StringVar(value="")
        self._refresh_tool_readiness()

        self._build_ui()
        self._apply_theme(self.theme_name, persist=False)
        self._apply_language(self.lang, persist=False)

        from locked_file_manager.bg_watcher import ResurrectionBgWatcher

        self._resurrection_watcher = ResurrectionBgWatcher(
            self.root,
            on_resurrected=self._on_resurrection_detected,
        )
        self._resurrection_watcher.start()
        if invalid_limit:
            _LOG.warning("Invalid saved Decepticon limit: %r", saved_limit)
            messagebox.showwarning(self._t("static_limit_title"), self._t("static_limit_invalid"))
        _LOG.info("GUI started (theme=%s, lang=%s)", self.theme_name, self.lang)

        if initial_file and Path(initial_file).is_file():
            self.root.after(
                200,
                lambda: self.start_analysis(use_llm=True, source="startup_argument"),
            )
        else:
            self.root.after(200, self.check_llm_health)

    def _t(self, key: str) -> str:
        return tr(getattr(self, "lang", "ko"), key)

    def _on_resurrection_detected(self, hits: list[dict[str, object]]) -> None:
        paths = "\n".join(f"• {h.get('path')}" for h in hits[:5])
        if messagebox.askyesno(
            "재생성 파일 탐지 경고",
            "감시 중이던 파일이 디스크에 다시 생성되었습니다:\n\n"
            f"{paths}\n\n'잠긴 파일 관리' 창을 열어 확인·격리할까요?",
            parent=self.root,
        ):
            self.file_var.set(str(hits[0].get("path") or ""))
            self.open_locked_file_manager()

    def _on_close(self) -> None:
        watcher = getattr(self, "_resurrection_watcher", None)
        if watcher is not None:
            watcher.stop()
        event = self._active_hash_comparison
        if event is None:
            self.root.destroy()
            return
        if self._closing_after_hash:
            return
        if messagebox.askyesno(
            "종료 확인",
            "진행 중인 해시 비교를 중지하고 종료하시겠습니까?\n"
            "현재 파일 처리와 이력 저장이 끝날 때까지 기다립니다.",
            parent=self.root,
        ):
            self._closing_after_hash = True
            event.set()
            self.status_var.set(self._t("st_closing_hash"))

    @staticmethod
    def _parse_non_negative_int(value: object, default: int) -> int:
        if isinstance(value, bool):
            return default
        try:
            parsed = int(str(value).strip())
        except (TypeError, ValueError):
            return default
        return parsed if parsed >= 0 else default

    def _effective_analysis_limit_bytes(self) -> int:
        if self._static_analysis_limit_mib <= 0:
            return 100 * 1024 * 1024 * 1024
        return self._static_analysis_limit_mib * 1024 * 1024

    def _format_static_limit_label(self) -> str:
        size = "∞" if self._static_analysis_limit_mib <= 0 else str(self._static_analysis_limit_mib)
        return self._t("static_limit_button").format(size=size)

    def _tool_settings(self) -> dict[str, object]:
        settings: dict[str, object] = {
            "capa_path": self.tool_path_vars["capa"].get().strip(),
            "floss_path": self.tool_path_vars["floss"].get().strip(),
            "yara_path": self.tool_path_vars["yara"].get().strip(),
            "yara_rules_path": self.yara_rules_path_var.get().strip(),
            "tool_search_root": self.tool_search_root_var.get().strip(),
            "llm_url": self.llm_url_var.get().strip(),
            "llm_model": self.model_var.get().strip(),
            "llm_unlimited": bool(self.llm_unlimited_var.get()),
            "decepticon_limit_mib": self._static_analysis_limit_mib,
            "capa_timeout_seconds": TriageApp._parse_non_negative_int(
                getattr(self, "_capa_timeout_seconds", TriageApp._LOW_SPEC_CAPA_TIMEOUT_SECONDS),
                TriageApp._LOW_SPEC_CAPA_TIMEOUT_SECONDS,
            ),
            "tool_timeout_seconds": TriageApp._parse_non_negative_int(
                getattr(self, "_tool_timeout_seconds", TriageApp._LOW_SPEC_TOOL_TIMEOUT_SECONDS),
                TriageApp._LOW_SPEC_TOOL_TIMEOUT_SECONDS,
            ),
            "llm_timeout_seconds": TriageApp._parse_non_negative_int(
                getattr(self, "_llm_timeout_seconds", TriageApp._LOW_SPEC_LLM_TIMEOUT_SECONDS),
                TriageApp._LOW_SPEC_LLM_TIMEOUT_SECONDS,
            ),
            "tool_enabled": {
                name: bool(var.get()) for name, var in self.tool_enabled_vars.items()
            },
        }
        settings.update({
            f"{name}_repo_dir": str(path)
            for name, path in self.tool_repo_dirs.items()
        })
        return settings

    def _enabled_tools_list(self) -> list[str]:
        return [name for name in ALL_PIPELINE_TOOLS if self.tool_enabled_vars[name].get()]

    def _on_tool_toggle(self) -> None:
        self._update_pipeline_action_labels()
        self._persist_settings()

    def _update_pipeline_action_labels(self) -> None:
        if not hasattr(self, "btn_static"):
            return
        active = len(self._enabled_tools_list())
        total = len(ALL_PIPELINE_TOOLS)
        self.btn_static.set_text(
            self._t("btn_static_fmt").format(active=active, total=total)
        )
        self.btn_ai.set_text(
            self._t("btn_ai_fmt").format(active=active, total=total)
        )

    def _format_repository_status(self) -> str:
        labels = ", ".join(
            f"{name.upper()}: {path}"
            for name, path in sorted(self.tool_repo_dirs.items())
        )
        return self._t("tool_repo_status").format(
            found=len(self.tool_repo_dirs),
            total=len(ANALYSIS_REPOSITORY_NAMES),
            paths=labels or self._t("tool_repo_none"),
        )

    def _persist_settings(self) -> None:
        try:
            save_settings(self.theme_name, self.lang, self._tool_settings())
        except OSError as exc:
            _LOG.error("Could not save GUI settings: %s", exc)
            messagebox.showerror("설정 저장 오류", str(exc))

    def _toggle_fullscreen(self) -> None:
        self._fullscreen = not self._fullscreen
        if self._fullscreen:
            self._pre_fs_geom = self.root.geometry()
            self.root.attributes("-fullscreen", True)
        else:
            self.root.attributes("-fullscreen", False)
            self.root.geometry(self._pre_fs_geom)

    def _exit_fullscreen(self) -> None:
        if self._fullscreen:
            self._toggle_fullscreen()

    def _build_ui(self) -> None:
        t = self.colors
        # 1) 상단 1단 연결형 탭 바 (5개 업무 탭 | 테마 · Language · Help · 우측 [F11] 단독)
        header = tk.Frame(self.root, bg=t["panel"], padx=10, pady=0)
        header.pack(fill="x", side="top")
        self._panel_widgets.append((header, "panel"))

        for key, width in (
            ("file", 116),
            ("folder", 98),
            ("hash", 92),
            ("pc", 116),
            ("locked", 82),
            ("tools", 96),
        ):
            nb = RoundedButton(
                header,
                "",
                lambda k=key: self._select_nav_tab(k),
                tab_mode=True,
                width=width,
                height=30,
                parent_bg=t["panel"],
            )
            nb.pack(side="left", anchor="s", padx=1, pady=(5, 0))
            self._buttons_by_parent.append((nb, "panel"))
            self._nav_buttons[key] = nb

        sep_nav = tk.Frame(header, bg=t["border"], width=1, height=18)
        sep_nav.pack(side="left", padx=(6, 6), pady=6)
        self._panel_widgets.append((sep_nav, "border"))

        for key, fixed_label, width in (
            ("theme", "", 74),
            ("lang", "Language", 78),
            ("help", "Help", 52),
        ):
            nb = RoundedButton(
                header,
                fixed_label,
                lambda k=key: self._select_nav_tab(k),
                tab_mode=True,
                width=width,
                height=30,
                parent_bg=t["panel"],
            )
            nb.pack(side="left", anchor="s", padx=1, pady=(5, 0))
            self._buttons_by_parent.append((nb, "panel"))
            self._nav_buttons[key] = nb

        self.btn_theme = self._nav_buttons["theme"]
        self.btn_lang = self._nav_buttons["lang"]

        self.btn_fs = RoundedButton(header, "", self._toggle_fullscreen, width=48, height=26, parent_bg=t["panel"])
        self.btn_fs.pack(side="right", padx=(2, 0), pady=5)
        self._buttons_by_parent.append((self.btn_fs, "panel"))

        # 2) 기능별 2단 연결형 리본 패널 (4면 1px Accent 테두리 + 활성 탭 하단 선 제거 브릿지)
        cfg = tk.Frame(
            self.root, bg=t["card"], padx=10, pady=6, highlightbackground=t["accent"], highlightthickness=1
        )
        cfg.pack(fill="x", padx=0, pady=(0, 6))
        self._ribbon_frame = cfg
        self._panel_widgets.append((cfg, "card"))

        self._tab_connector = tk.Frame(self.root, bg=t["card"], height=3, bd=0, highlightthickness=0)
        header.bind("<Map>", lambda _e: self.root.after_idle(self._update_tab_connector))
        header.bind("<Configure>", lambda _e: self.root.after_idle(self._update_tab_connector))
        cfg.bind("<Map>", lambda _e: self.root.after_idle(self._update_tab_connector))
        cfg.bind("<Configure>", lambda _e: self.root.after_idle(self._update_tab_connector))
        self.root.after(50, self._update_tab_connector)

        common_right = tk.Frame(cfg, bg=t["card"])
        common_right.pack(side="right", padx=(6, 0))
        self._panel_widgets.append((common_right, "card"))

        self.btn_clear = RoundedButton(
            common_right, "", self.clear_results, ribbon_action=True, icon="⌫", width=62, height=48, parent_bg=t["card"]
        )
        self.btn_clear.pack(side="right", padx=(4, 0))
        self._buttons_by_parent.append((self.btn_clear, "card"))

        self.btn_save = RoundedButton(
            common_right, "", self.save_report, ribbon_action=True, icon="💾", width=60, height=48, parent_bg=t["card"]
        )
        self.btn_save.pack(side="right")
        self._buttons_by_parent.append((self.btn_save, "card"))

        sep_common = tk.Frame(common_right, bg=t["border"], width=1, height=34)
        sep_common.pack(side="right", padx=(6, 6))
        self._panel_widgets.append((sep_common, "border"))

        # 2-1) 파일 분석 탭
        p_file = tk.Frame(cfg, bg=t["card"])
        self._panel_widgets.append((p_file, "card"))
        self._sub_panels["file"] = p_file

        self.lbl_target = tk.Label(p_file, text="", anchor="w", bg=t["card"], fg=t["muted"], font=FONT_BOLD)
        self.lbl_target.pack(side="left", padx=(0, 6))
        self._labels_fg.append((self.lbl_target, "card", "muted"))

        ent_file = tk.Text(
            p_file,
            height=2,
            width=24,
            wrap="char",
            bg=t["input"],
            fg=t["fg"],
            insertbackground=t["fg"],
            relief="flat",
            font=FONT_MONO,
            padx=6,
            pady=4,
            highlightbackground=t["border"],
            highlightthickness=1,
        )
        ent_file.pack(side="left", fill="x", expand=True, padx=(0, 6), pady=2)
        self.ent_file = ent_file
        self._entries.append(ent_file)

        self._syncing_file_var = False
        if self.file_var.get():
            ent_file.insert("1.0", self.file_var.get())

        def _sync_text_to_var(_event: tk.Event | None = None) -> None:
            if self._syncing_file_var:
                return
            raw = ent_file.get("1.0", "end-1c").replace("\r", "").replace("\n", "")
            if raw != self.file_var.get():
                self._syncing_file_var = True
                try:
                    self.file_var.set(raw)
                finally:
                    self._syncing_file_var = False

        def _sync_var_to_text(*_args: object) -> None:
            if self._syncing_file_var:
                return
            val = self.file_var.get()
            if ent_file.get("1.0", "end-1c") != val:
                self._syncing_file_var = True
                try:
                    ent_file.delete("1.0", "end")
                    if val:
                        ent_file.insert("1.0", val)
                finally:
                    self._syncing_file_var = False

        def _on_file_return(_event: tk.Event) -> str:
            _sync_text_to_var()
            return "break"

        def _on_file_tab(event: tk.Event) -> str:
            event.widget.tk_focusNext().focus()
            return "break"

        self.file_var.trace_add("write", _sync_var_to_text)
        ent_file.bind("<KeyRelease>", _sync_text_to_var)
        ent_file.bind("<FocusOut>", _sync_text_to_var)
        ent_file.bind("<<Paste>>", lambda _e: self.root.after(1, _sync_text_to_var))
        ent_file.bind("<Return>", _on_file_return)
        ent_file.bind("<Tab>", _on_file_tab)

        self.btn_browse = RoundedButton(
            p_file, "", self.browse_file, ribbon_action=True, icon="📂", width=72, height=48, parent_bg=t["card"]
        )
        self.btn_browse.pack(side="left", padx=2)
        self._buttons_by_parent.append((self.btn_browse, "card"))

        self.btn_static = RoundedButton(
            p_file, "", lambda: self.start_analysis(use_llm=False), ribbon_action=True, icon="🔍", width=98, height=48, parent_bg=t["card"]
        )
        self.btn_static.pack(side="left", padx=2)
        self._buttons_by_parent.append((self.btn_static, "card"))

        self.btn_ai = RoundedButton(
            p_file, "", lambda: self.start_analysis(use_llm=True), icon="⚡", accent=True, width=98, height=48, parent_bg=t["card"]
        )
        self.btn_ai.pack(side="left", padx=2)
        self._buttons_by_parent.append((self.btn_ai, "card"))

        self.btn_stop = RoundedButton(
            p_file, "", self.cancel_current_analysis, ribbon_action=True, icon="■", width=56, height=48, parent_bg=t["card"]
        )
        self.btn_stop.pack(side="left", padx=2)
        self.btn_stop.set_enabled(False)
        self._buttons_by_parent.append((self.btn_stop, "card"))

        self.btn_ws_copy = RoundedButton(
            p_file, "", self.copy_to_decepticon_workspace, ribbon_action=True, icon="📋", width=116, height=48, parent_bg=t["card"]
        )
        self.btn_ws_copy.pack(side="left", padx=2)
        self._buttons_by_parent.append((self.btn_ws_copy, "card"))

        # 2-2) 폴더 점검 탭
        p_folder = tk.Frame(cfg, bg=t["card"])
        self._panel_widgets.append((p_folder, "card"))
        self._sub_panels["folder"] = p_folder

        self.btn_folder = RoundedButton(
            p_folder, "", self.start_folder_audit, icon="📁", accent=True, width=92, height=48, parent_bg=t["card"]
        )
        self.btn_folder.pack(side="left", padx=(0, 4))
        self._buttons_by_parent.append((self.btn_folder, "card"))

        self.btn_diff_json = RoundedButton(
            p_folder, "", self.compare_folder_baseline, ribbon_action=True, icon="⚖", width=106, height=48, parent_bg=t["card"]
        )
        self.btn_diff_json.pack(side="left", padx=(0, 12))
        self._buttons_by_parent.append((self.btn_diff_json, "card"))

        self.chk_gi = tk.Checkbutton(
            p_folder, text="", variable=self.respect_gitignore_var,
            bg=t["card"], fg=t["fg"], selectcolor=t["input"],
            activebackground=t["card"], activeforeground=t["fg"], font=FONT_UI,
        )
        self.chk_gi.pack(side="left", padx=(0, 12))
        self._checks.append(self.chk_gi)

        self.chk_src = tk.Checkbutton(
            p_folder, text="", variable=self.source_only_var,
            bg=t["card"], fg=t["fg"], selectcolor=t["input"],
            activebackground=t["card"], activeforeground=t["fg"], font=FONT_UI,
        )
        self.chk_src.pack(side="left")
        self._checks.append(self.chk_src)

        # 2-2b) 해시 검사 탭
        p_hash = tk.Frame(cfg, bg=t["card"])
        self._panel_widgets.append((p_hash, "card"))
        self._sub_panels["hash"] = p_hash

        self._hash_buttons: list[tuple[RoundedButton, str]] = []
        hash_specs = (
            ("hash_save_file", "📄", self.save_file_hash_baseline, False, 108),
            ("hash_save_folder", "📁", self.save_folder_hash_baseline, False, 108),
            ("hash_compare", "⚖", self.compare_hash_baseline, True, 108),
            ("hash_compare_fast", "⚡", lambda: self.compare_hash_baseline(fast=True), False, 96),
            ("hash_check_external", "🔎", self.verify_external_hash, False, 108),
            ("hash_history", "📜", self.show_hash_history, False, 96),
        )
        for tkey, icon_ch, cmd, is_acc, w in hash_specs:
            hb = RoundedButton(
                p_hash, "", cmd, ribbon_action=not is_acc, accent=is_acc, icon=icon_ch,
                width=w, height=48, parent_bg=t["card"]
            )
            hb.pack(side="left", padx=(0, 6))
            self._buttons_by_parent.append((hb, "card"))
            self._hash_buttons.append((hb, tkey))

        # 2-3) PC · 감시 탭
        p_pc = tk.Frame(cfg, bg=t["card"])
        self._panel_widgets.append((p_pc, "card"))
        self._sub_panels["pc"] = p_pc

        self.btn_pc = RoundedButton(
            p_pc, "", self.start_pc_audit, icon="🛡", accent=True, width=92, height=48, parent_bg=t["card"]
        )
        self.btn_pc.pack(side="left", padx=(0, 4))
        self._buttons_by_parent.append((self.btn_pc, "card"))

        self.btn_pc_base = RoundedButton(
            p_pc, "", self.save_current_pc_baseline, ribbon_action=True, icon="💾", width=110, height=48, parent_bg=t["card"]
        )
        self.btn_pc_base.pack(side="left", padx=(0, 4))
        self._buttons_by_parent.append((self.btn_pc_base, "card"))

        self.btn_watch = RoundedButton(
            p_pc, "", self.toggle_folder_watch, ribbon_action=True, icon="👁", width=92, height=48, parent_bg=t["card"]
        )
        self.btn_watch.pack(side="left", padx=(0, 4))
        self._buttons_by_parent.append((self.btn_watch, "card"))

        self.watch_status_var = tk.StringVar(value="")
        self.lbl_watch_dir = tk.Label(
            p_pc, textvariable=self.watch_status_var, bg=t["card"], fg=t["muted"], font=FONT_UI, anchor="w"
        )
        self.lbl_watch_dir.pack(side="left", padx=(10, 0), fill="x", expand=True)
        self._labels_fg.append((self.lbl_watch_dir, "card", "muted"))

        # 2-4) 설정 · AI 탭
        p_ai = tk.Frame(cfg, bg=t["card"])
        self._panel_widgets.append((p_ai, "card"))
        self._sub_panels["ai"] = p_ai

        self.lbl_llm_url = tk.Label(p_ai, text="", anchor="w", bg=t["card"], fg=t["muted"], font=FONT_BOLD)
        self.lbl_llm_url.pack(side="left", padx=(0, 6))
        self._labels_fg.append((self.lbl_llm_url, "card", "muted"))

        ent_url = tk.Entry(
            p_ai, textvariable=self.llm_url_var, width=26, bg=t["input"], fg=t["fg"],
            insertbackground=t["fg"], relief="flat", font=FONT_MONO,
        )
        ent_url.pack(side="left", ipady=4, padx=(0, 10))
        self._entries.append(ent_url)

        self.lbl_model = tk.Label(p_ai, text="", anchor="w", bg=t["card"], fg=t["muted"], font=FONT_BOLD)
        self.lbl_model.pack(side="left", padx=(0, 6))
        self._labels_fg.append((self.lbl_model, "card", "muted"))

        ent_model = tk.Entry(
            p_ai, textvariable=self.model_var, width=18, bg=t["input"], fg=t["fg"],
            insertbackground=t["fg"], relief="flat", font=FONT_MONO,
        )
        ent_model.pack(side="left", ipady=4, padx=(0, 4))
        self._entries.append(ent_model)

        self.btn_model = RoundedButton(
            p_ai, "▾", self._show_model_menu, width=30, height=28, parent_bg=t["card"]
        )
        self.btn_model.pack(side="left", padx=(0, 8))
        self._buttons_by_parent.append((self.btn_model, "card"))

        self.btn_ping = RoundedButton(p_ai, "", self.check_llm_health, width=76, height=28, parent_bg=t["card"])
        self.btn_ping.pack(side="left", padx=(0, 6))
        self._buttons_by_parent.append((self.btn_ping, "card"))

        self.llm_badge = tk.Label(
            p_ai, text="", bg=t["btn"], fg=t["fg"], font=FONT_BOLD, padx=8, pady=4, cursor="hand2"
        )
        self.llm_badge.pack(side="left", padx=(0, 6))
        self.llm_badge.bind("<Button-1>", lambda _e: self._on_llm_badge_click())

        self.chk_llm_unlimited = tk.Checkbutton(
            p_ai,
            text="",
            variable=self.llm_unlimited_var,
            command=self._on_llm_unlimited_toggle,
            bg=t["card"],
            fg=t["fg"],
            selectcolor=t["input"],
            activebackground=t["card"],
            activeforeground=t["fg"],
            font=FONT_BOLD,
        )
        self.chk_llm_unlimited.pack(side="left", padx=(6, 8))
        self._checks.append(self.chk_llm_unlimited)

        self.btn_static_limit = RoundedButton(
            p_ai, "", self._set_static_analysis_limit, width=132, height=28, parent_bg=t["card"]
        )
        self.btn_static_limit.pack(side="left", padx=(0, 8))
        self._buttons_by_parent.append((self.btn_static_limit, "card"))

        self.btn_go_tools = RoundedButton(
            p_ai, "", lambda: self._select_nav_tab("tools"), width=82, height=28, parent_bg=t["card"]
        )
        self.btn_go_tools.pack(side="left")
        self._buttons_by_parent.append((self.btn_go_tools, "card"))

        p_tools = tk.Frame(cfg, bg=t["card"])
        self._panel_widgets.append((p_tools, "card"))
        self._sub_panels["tools"] = p_tools

        tool_actions = tk.Frame(p_tools, bg=t["card"])
        tool_actions.pack(fill="x")
        self._panel_widgets.append((tool_actions, "card"))

        self.btn_toggle_paths = RoundedButton(
            tool_actions,
            "",
            self._toggle_paths_panel,
            width=86,
            height=28,
            parent_bg=t["card"],
        )
        self.btn_toggle_paths.pack(side="left", padx=(0, 8))
        self._buttons_by_parent.append((self.btn_toggle_paths, "card"))

        self._tool_checks: dict[str, tk.Checkbutton] = {}
        for name in ALL_PIPELINE_TOOLS:
            check = tk.Checkbutton(
                tool_actions,
                text=self._t(f"tool_{name}"),
                variable=self.tool_enabled_vars[name],
                command=self._on_tool_toggle,
                bg=t["card"],
                fg=t["fg"],
                selectcolor=t["input"],
                activebackground=t["card"],
                activeforeground=t["fg"],
                font=FONT_BOLD,
            )
            check.pack(side="left", padx=(0, 6))
            self._checks.append(check)
            self._tool_checks[name] = check

        tool_settings_row = tk.Frame(p_tools, bg=t["card"])
        tool_settings_row.pack(fill="x", pady=(6, 0))
        self._panel_widgets.append((tool_settings_row, "card"))

        self.tool_setting_labels: dict[str, tk.Label] = {}
        for key, var in (
            ("capa_timeout", self.capa_timeout_var),
            ("other_timeout", self.tool_timeout_var),
            ("llm_timeout", self.llm_timeout_var),
            ("limit_mib", self.static_limit_var),
        ):
            lbl = tk.Label(
                tool_settings_row, text="", bg=t["card"], fg=t["muted"], font=FONT_BOLD, anchor="w"
            )
            lbl.pack(side="left", padx=(0, 4))
            self._labels_fg.append((lbl, "card", "muted"))
            self.tool_setting_labels[key] = lbl
            ent = tk.Entry(
                tool_settings_row,
                textvariable=var,
                width=5,
                bg=t["input"],
                fg=t["fg"],
                insertbackground=t["fg"],
                relief="flat",
                font=FONT_MONO,
                justify="right",
            )
            ent.pack(side="left", padx=(0, 6), ipady=3)
            self._entries.append(ent)

        self.btn_apply_settings = RoundedButton(
            tool_settings_row,
            "",
            self._apply_control_panel_settings,
            accent=True,
            width=76,
            height=26,
            parent_bg=t["card"],
        )
        self.btn_apply_settings.pack(side="left", padx=(0, 4))
        self._buttons_by_parent.append((self.btn_apply_settings, "card"))

        self.btn_reset_settings = RoundedButton(
            tool_settings_row,
            "",
            self._restore_low_spec_defaults,
            width=102,
            height=26,
            parent_bg=t["card"],
        )
        self.btn_reset_settings.pack(side="left", padx=(0, 4))
        self._buttons_by_parent.append((self.btn_reset_settings, "card"))

        self.btn_no_limits = RoundedButton(
            tool_settings_row,
            "",
            self._enable_no_limits,
            width=102,
            height=26,
            parent_bg=t["card"],
        )
        self.btn_no_limits.pack(side="left", padx=(0, 6))
        self._buttons_by_parent.append((self.btn_no_limits, "card"))

        self.btn_go_ai = RoundedButton(
            tool_settings_row,
            "",
            lambda: self._select_nav_tab("ai"),
            width=74,
            height=26,
            parent_bg=t["card"],
        )
        self.btn_go_ai.pack(side="left")
        self._buttons_by_parent.append((self.btn_go_ai, "card"))

        self.lbl_readiness = tk.Label(
            p_tools,
            textvariable=self.tool_readiness_var,
            bg=t["card"],
            fg=t["muted"],
            font=FONT_UI,
            anchor="w",
        )
        self.lbl_readiness.pack(fill="x", pady=(4, 0))
        self._labels_fg.append((self.lbl_readiness, "card", "muted"))

        self.tool_paths_frame = tk.Frame(p_tools, bg=t["card"])
        self._panel_widgets.append((self.tool_paths_frame, "card"))
        tool_paths = self.tool_paths_frame
        for col in (1, 4):
            tool_paths.grid_columnconfigure(col, weight=1)

        self.tool_path_labels: dict[str, tk.Label] = {}
        self.tool_path_entries: dict[str, tk.Entry] = {}
        self.tool_path_buttons: dict[str, RoundedButton] = {}
        path_rows = (
            (0, "capa", "floss"),
            (1, "yara", "yara_rules"),
        )
        for row, left_key, right_key in path_rows:
            for label_col, entry_col, button_col, key in (
                (0, 1, 2, left_key),
                (3, 4, 5, right_key),
            ):
                if key == "yara_rules":
                    label = tk.Label(
                        tool_paths, text="", bg=t["card"], fg=t["muted"], font=FONT_BOLD, anchor="w"
                    )
                    entry_var = self.yara_rules_path_var
                    browse_cmd = self.browse_yara_rules
                else:
                    label = tk.Label(
                        tool_paths, text="", bg=t["card"], fg=t["muted"], font=FONT_BOLD, anchor="w"
                    )
                    entry_var = self.tool_path_vars[key]
                    browse_cmd = lambda n=key: self.browse_tool_executable(n)
                label.grid(row=row, column=label_col, sticky="w", padx=(0, 5), pady=2)
                self._labels_fg.append((label, "card", "muted"))
                self.tool_path_labels[key] = label
                entry = tk.Entry(
                    tool_paths,
                    textvariable=entry_var,
                    bg=t["input"],
                    fg=t["fg"],
                    insertbackground=t["fg"],
                    relief="flat",
                    font=FONT_MONO,
                )
                entry.grid(row=row, column=entry_col, sticky="ew", padx=(0, 5), pady=2, ipady=3)
                self._entries.append(entry)
                self.tool_path_entries[key] = entry
                button = RoundedButton(
                    tool_paths, "", browse_cmd, width=62, height=26, parent_bg=t["card"]
                )
                button.grid(row=row, column=button_col, sticky="e", padx=(0, 10), pady=1)
                self._buttons_by_parent.append((button, "card"))
                self.tool_path_buttons[key] = button

        search_label = tk.Label(
            tool_paths, text="", bg=t["card"], fg=t["muted"], font=FONT_BOLD, anchor="w"
        )
        search_label.grid(row=2, column=0, sticky="w", padx=(0, 5), pady=(5, 2))
        self._labels_fg.append((search_label, "card", "muted"))
        self.tool_path_labels["search_root"] = search_label
        search_entry = tk.Entry(
            tool_paths,
            textvariable=self.tool_search_root_var,
            bg=t["input"],
            fg=t["fg"],
            insertbackground=t["fg"],
            relief="flat",
            font=FONT_MONO,
        )
        search_entry.grid(row=2, column=1, columnspan=3, sticky="ew", padx=(0, 5), pady=(5, 2), ipady=3)
        self._entries.append(search_entry)
        self.tool_path_entries["search_root"] = search_entry
        search_button = RoundedButton(
            tool_paths,
            "",
            self.browse_repository_search_root,
            width=62,
            height=26,
            parent_bg=t["card"],
        )
        search_button.grid(row=2, column=4, sticky="e", padx=(0, 5), pady=(4, 1))
        self._buttons_by_parent.append((search_button, "card"))
        self.tool_path_buttons["search_root"] = search_button

        self.btn_detect_tools = RoundedButton(
            tool_paths,
            "",
            self.auto_detect_tools,
            width=96,
            height=26,
            parent_bg=t["card"],
        )
        self.btn_detect_tools.grid(row=2, column=5, sticky="e", padx=(0, 10), pady=(4, 1))
        self._buttons_by_parent.append((self.btn_detect_tools, "card"))

        repo_status = tk.Label(
            tool_paths,
            textvariable=self.tool_repo_status_var,
            bg=t["card"],
            fg=t["muted"],
            anchor="w",
            justify="left",
            wraplength=900,
            font=FONT_UI,
        )
        repo_status.grid(row=3, column=0, columnspan=6, sticky="ew", pady=(3, 0))
        self._labels_fg.append((repo_status, "card", "muted"))

        self._select_nav_tab("file")

        # 4) 요약 카드 (해시 / 포맷 / 엔트로피 / 위험 점수)
        summary = tk.Frame(
            self.root, bg=t["panel"], padx=12, pady=8, highlightbackground=t["border"], highlightthickness=1
        )
        summary.pack(fill="x", padx=10, pady=(0, 6))
        self._summary_frame = summary
        self._panel_widgets.append((summary, "panel"))

        self.meta_labels: dict[str, tk.Label] = {}
        self.card_title_labels: dict[str, tk.Label] = {}
        summary.columnconfigure(2, weight=1)
        fields = [
            ("format", "card_fmt", 0, 0, 1),
            ("packer", "card_packer", 0, 1, 1),
            ("risk", "card_risk", 0, 2, 1),
            ("sha256", "card_sha", 1, 0, 4),
        ]
        for key, title_key, row, col, span in fields:
            box = tk.Frame(summary, bg=t["panel"])
            box.grid(
                row=row,
                column=col,
                columnspan=span,
                sticky="ew",
                padx=(0 if col == 0 else 14, 0),
                pady=(6, 0) if row > 0 else (0, 0),
            )
            self._panel_widgets.append((box, "panel"))
            tlbl = tk.Label(box, text="", bg=t["panel"], fg=t["muted"], font=FONT_UI)
            tlbl.pack(anchor="w")
            self._labels_fg.append((tlbl, "panel", "muted"))
            self.card_title_labels[key] = tlbl
            wrap = 780 if key == "sha256" else (440 if key == "risk" else 0)
            lbl = tk.Label(
                box,
                text="-",
                bg=t["panel"],
                fg=t["fg"],
                font=FONT_BOLD,
                justify="left",
                wraplength=wrap,
            )
            lbl.pack(anchor="w")
            self._labels_fg.append((lbl, "panel", "fg"))
            self.meta_labels[key] = lbl

        self.btn_actions = RoundedButton(
            summary, "", self._show_actions_menu, width=74, height=28, parent_bg=t["panel"]
        )
        self.btn_actions.grid(row=0, column=3, sticky="e", padx=(10, 0))
        self._buttons_by_parent.append((self.btn_actions, "panel"))

        # 5) 결과 검색 바 + 뷰 (기존 탭 + 확장 도구 결과)
        search_bar = tk.Frame(self.root, bg=t["panel"], padx=8, pady=4)
        search_bar.pack(fill="x", padx=10, pady=(0, 4))
        self._search_bar_frame = search_bar
        self._panel_widgets.append((search_bar, "panel"))
        self.lbl_search = tk.Label(
            search_bar, text="", bg=t["panel"], fg=t["muted"], font=FONT_UI
        )
        self.lbl_search.pack(side="left", padx=(0, 6))
        self._labels_fg.append((self.lbl_search, "panel", "muted"))

        self.result_search_var = tk.StringVar(value="")
        self.ent_result_search = tk.Entry(
            search_bar,
            textvariable=self.result_search_var,
            width=28,
            bg=t["input"],
            fg=t["fg"],
            insertbackground=t["fg"],
            relief="flat",
            font=FONT_UI,
        )
        self.ent_result_search.pack(side="left", ipady=3, padx=(0, 6))
        self.ent_result_search.bind("<Return>", lambda _e: self._run_tab_search(1))
        self.ent_result_search.bind("<Shift-Return>", lambda _e: self._run_tab_search(-1))
        self._entries.append(self.ent_result_search)

        self.btn_search_prev = RoundedButton(
            search_bar, "", lambda: self._run_tab_search(-1), width=64, height=24, parent_bg=t["panel"]
        )
        self.btn_search_prev.pack(side="left", padx=(0, 4))
        self._buttons_by_parent.append((self.btn_search_prev, "panel"))

        self.btn_search_next = RoundedButton(
            search_bar, "", lambda: self._run_tab_search(1), width=64, height=24, parent_bg=t["panel"]
        )
        self.btn_search_next.pack(side="left", padx=(0, 8))
        self._buttons_by_parent.append((self.btn_search_next, "panel"))

        self.search_count_var = tk.StringVar(value="")
        lbl_scnt = tk.Label(
            search_bar, textvariable=self.search_count_var, bg=t["panel"], fg=t["muted"], font=FONT_UI
        )
        lbl_scnt.pack(side="left")
        self._labels_fg.append((lbl_scnt, "panel", "muted"))

        self.btn_web_view = RoundedButton(
            search_bar, "", self.open_web_preview, width=96, height=24, parent_bg=t["panel"]
        )
        self.btn_web_view.pack(side="right")
        self._buttons_by_parent.append((self.btn_web_view, "panel"))

        self.btn_reanalyze_ai = RoundedButton(
            search_bar, "", self.reanalyze_ai_only, accent=True, width=136, height=24, parent_bg=t["panel"]
        )
        self.btn_reanalyze_ai.pack(side="right", padx=(0, 6))
        self.btn_reanalyze_ai.set_enabled(False)
        self._buttons_by_parent.append((self.btn_reanalyze_ai, "panel"))

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=(0, 6))
        self.notebook.bind("<<NotebookTabChanged>>", lambda _e: self._on_result_tab_changed())

        self.txt_ai = self._make_text_tab(self.notebook, "tab_ai", FONT_UI)
        self.txt_static = self._make_text_tab(self.notebook, "tab_static", FONT_MONO)
        self.txt_rea = self._make_text_tab(self.notebook, "tab_rea", FONT_MONO)
        self.tool_results_frame = tk.Frame(self.notebook, bg=t["input"])
        self.notebook.add(self.tool_results_frame, text=self._t("tab_tools"))
        self._tab_frames.append(self.tool_results_frame)
        self.tool_results_notebook = ttk.Notebook(self.tool_results_frame)
        self.tool_results_notebook.pack(fill="both", expand=True)
        self.tool_results_notebook.bind("<<NotebookTabChanged>>", lambda _e: self._on_result_tab_changed())
        self.tool_result_texts: dict[str, tk.Text] = {}
        self.tool_result_frames: dict[str, tk.Frame] = {}
        for name in ("capa", "floss", "yara"):
            self.tool_result_texts[name] = self._make_text_tab(
                self.tool_results_notebook, f"tool_{name}", FONT_MONO
            )
            self.tool_result_frames[name] = self.tool_result_texts[name].master
        self.tool_result_texts["pipeline"] = self._make_text_tab(
            self.tool_results_notebook, "tool_pipeline", FONT_MONO
        )
        self.tool_result_frames["pipeline"] = self.tool_result_texts["pipeline"].master
        self.txt_folder = self._make_text_tab(self.notebook, "tab_folder", FONT_MONO)
        self.txt_pc = self._make_text_tab(self.notebook, "tab_pc", FONT_MONO)
        self.txt_json = self._make_text_tab(self.notebook, "tab_json", FONT_MONO)

        # 6) 하단 상태바 (좌측 70% 상태 / 우측 30% 호버 도움말, 1024px 잘림 방지)
        status_bar = tk.Frame(self.root, bg=t["panel"], padx=10, pady=5)
        status_bar.pack(fill="x", side="bottom", before=self.notebook)
        status_bar.columnconfigure(0, weight=7, uniform="status")
        status_bar.columnconfigure(1, weight=3, uniform="status")
        self._panel_widgets.append((status_bar, "panel"))
        lbl_status = tk.Label(
            status_bar, textvariable=self.status_var, bg=t["panel"], fg=t["muted"], font=FONT_UI, anchor="w"
        )
        lbl_status.grid(row=0, column=0, sticky="ew")
        self._labels_fg.append((lbl_status, "panel", "muted"))
        self.lbl_help = tk.Label(
            status_bar,
            textvariable=self.help_var,
            bg=t["panel"],
            fg=t["fg"],
            font=FONT_UI,
            anchor="e",
        )
        self.lbl_help.grid(row=0, column=1, sticky="ew", padx=(10, 0))
        self._labels_fg.append((self.lbl_help, "panel", "fg"))
        self._hover_help = TkHoverHelp(
            self.lbl_help,
            self.help_var,
            default_provider=lambda: button_help_text(
                self.lang,
                "default",
            ),
            text_provider=self._hover_help_text,
        )
        self._bind_button_help()
        self._build_global_tile_views()

    def _build_global_tile_views(self) -> None:
        t = self.colors
        self._tile_views: dict[str, tk.Frame] = {}
        self._theme_tiles: dict[str, RoundedButton] = {}
        self._lang_tiles: dict[str, RoundedButton] = {}

        # 2단 리본 서브 패널 (테마 / Language / Help 진입 안내 + 116px 통일 버튼)
        cfg = self._sub_panels["file"].master
        for key, icon, label, target_key in (
            ("theme", "🎨", "테마 선택", "theme"),
            ("lang", "🌐", "Language", "lang"),
            ("help", "❓", "Help / Guide", "help"),
        ):
            panel = tk.Frame(cfg, bg=t["card"])
            self._panel_widgets.append((panel, "card"))
            self._sub_panels[key] = panel
            btn = RoundedButton(
                panel,
                label,
                lambda k=target_key: self._select_nav_tab(k),
                icon=icon,
                width=116,
                height=48,
                parent_bg=t["card"],
            )
            btn.set_selected(True)
            btn.pack(side="left", padx=(0, 8))
            self._buttons_by_parent.append((btn, "card"))
            if key == "theme":
                self._theme_ribbon_btn = btn

        # 본문 타일 뷰 — 테마 5종 (166x58, 5열)
        v_theme = tk.Frame(self.root, bg=t["bg"], padx=18, pady=18)
        self._panel_widgets.append((v_theme, "bg"))
        lbl_t = tk.Label(v_theme, text="테마 선택 (5종)", bg=t["bg"], fg=t["fg"], font=FONT_TITLE, anchor="w")
        lbl_t.pack(fill="x", pady=(0, 12))
        self._labels_fg.append((lbl_t, "bg", "fg"))
        self._lbl_theme_view_title = lbl_t
        grid_t = tk.Frame(v_theme, bg=t["bg"])
        grid_t.pack(anchor="w")
        self._panel_widgets.append((grid_t, "bg"))
        for idx, name in enumerate(THEMES):
            r, c = divmod(idx, 5)
            tb = RoundedButton(
                grid_t,
                theme_label(self.lang, name),
                lambda n=name: self._apply_theme(n),
                accent=(name == self.theme_name),
                width=166,
                height=58,
                radius=4,
                parent_bg=t["bg"],
            )
            tb.grid(row=r, column=c, padx=8, pady=8)
            self._buttons_by_parent.append((tb, "bg"))
            self._theme_tiles[name] = tb
        self._tile_views["theme"] = v_theme

        # 본문 타일 뷰 — 표준 21개 언어 (166x58, 5열)
        v_lang = tk.Frame(self.root, bg=t["bg"], padx=18, pady=18)
        self._panel_widgets.append((v_lang, "bg"))
        lbl_l = tk.Label(v_lang, text="Language (21)", bg=t["bg"], fg=t["fg"], font=FONT_TITLE, anchor="w")
        lbl_l.pack(fill="x", pady=(0, 12))
        self._labels_fg.append((lbl_l, "bg", "fg"))
        grid_l = tk.Frame(v_lang, bg=t["bg"])
        grid_l.pack(anchor="w")
        self._panel_widgets.append((grid_l, "bg"))
        for idx, (code, label) in enumerate(SUPPORTED_LANGUAGES):
            r, c = divmod(idx, 5)
            lb = RoundedButton(
                grid_l,
                label,
                lambda c=code: self._apply_language(c),
                accent=(code == self.lang),
                width=166,
                height=58,
                radius=4,
                parent_bg=t["bg"],
            )
            lb.grid(row=r, column=c, padx=8, pady=8)
            self._buttons_by_parent.append((lb, "bg"))
            self._lang_tiles[code] = lb
        self._tile_views["lang"] = v_lang

        # 본문 뷰 — 잠긴 파일 / 격리 금고 (2개 1단 탭이 동일 결과창 공유)
        from locked_file_manager.dialog import build_locked_file_panel
        from locked_file_manager.safety import get_app_root

        p_locked = tk.Frame(cfg, bg=t["card"])
        self._panel_widgets.append((p_locked, "card"))
        self._sub_panels["locked"] = p_locked

        p_vault = tk.Frame(cfg, bg=t["card"])
        self._panel_widgets.append((p_vault, "card"))
        self._sub_panels["vault"] = p_vault

        v_locked = tk.Frame(self.root, bg=t["bg"])
        self._locked_file_panel = build_locked_file_panel(
            v_locked,
            dialog_parent=self.root,
            ribbon_parent=p_locked,
            vault_ribbon_parent=p_vault,
            colors=t,
            app_dir=get_app_root(),
            btn_cls=RoundedButton,
            font_ui=FONT_UI,
            font_mono=FONT_MONO,
            llm_url=self.llm_url_var.get().strip(),
            llm_model=self.model_var.get().strip(),
            lang=self.lang,
            triage_report=self._last_report,
            on_open_pc_audit=lambda: self._select_nav_tab("pc"),
            close_on_pc_audit=False,
        )
        self._tile_views["locked"] = v_locked
        self._tile_views["vault"] = v_locked

        # 잠긴 파일 <-> 격리 금고 2단 리본 전환 버튼
        from locked_file_manager.dialog_i18n import tr_lf

        self._btn_go_vault = RoundedButton(
            p_locked,
            tr_lf(self.lang, "tab_vault"),
            lambda: self._select_nav_tab("vault"),
            width=82,
            height=26,
            parent_bg=t["card"],
        )
        self._btn_go_vault.pack(side="right", padx=(6, 0), anchor="n")
        self._buttons_by_parent.append((self._btn_go_vault, "card"))

        self._btn_go_locked = RoundedButton(
            p_vault,
            tr_lf(self.lang, "tab_locked"),
            lambda: self._select_nav_tab("locked"),
            icon="🔒",
            width=76,
            height=48,
            parent_bg=t["card"],
        )
        self._btn_go_locked.pack(side="right", padx=(4, 0))
        self._buttons_by_parent.append((self._btn_go_locked, "card"))

        # 본문 뷰 — Help / 안내
        v_help = tk.Frame(self.root, bg=t["bg"], padx=18, pady=18)
        self._panel_widgets.append((v_help, "bg"))
        lbl_h = tk.Label(v_help, text=f"Static_Triage-GUI v{APP_VERSION}", bg=t["bg"], fg=t["fg"], font=FONT_TITLE, anchor="w")
        lbl_h.pack(fill="x", pady=(0, 10))
        self._labels_fg.append((lbl_h, "bg", "fg"))
        help_body = (
            "• F11 : 전체 화면 진입 / 해제 (Esc 보조 해제)\n"
            "• 제어판 : 분석 도구(Decepticon · REA · CAPA · FLOSS · YARA) 경로 및 타임아웃 설정\n"
            "• 파일 분석 : 실행하지 않고 안전한 임시 복사본으로 정적 분석 + 로컬 LLM 요약\n"
            "• 폴더 점검 : 배포 전 보안 점검 및 해시 기준 비교\n"
            "• PC · 감시 : 열린 포트 · 시작프로그램 · 폴더 감시 · 잠긴 파일 진단\n"
            "• 설정 · AI : 로컬 OpenAI 호환 API URL · 모델 · 무제한/타임아웃 설정\n"
            "• 테마 / Language : 5종 표준 테마 · 21개 UI 언어 즉시 전환 및 자동 저장\n"
            "• 로그 : logs\\YYYY-MM-DD_*.log (민감정보 제외, ERROR 스택 기록)"
        )
        lbl_hb = tk.Label(
            v_help, text=help_body, bg=t["bg"], fg=t["fg"], font=FONT_UI, justify="left", anchor="nw"
        )
        lbl_hb.pack(fill="both", expand=True)
        self._labels_fg.append((lbl_hb, "bg", "fg"))
        self._tile_views["help"] = v_help

    def _make_text_tab(self, notebook: ttk.Notebook, title_key: str, font: tuple) -> tk.Text:
        t = self.colors
        frame = tk.Frame(notebook, bg=t["input"])
        notebook.add(frame, text=self._t(title_key))
        self._tab_frames.append(frame)
        scroll = tk.Scrollbar(frame)
        scroll.pack(side="right", fill="y")
        txt = tk.Text(
            frame,
            wrap="word",
            bg=t["input"],
            fg=t["fg"],
            insertbackground=t["fg"],
            relief="flat",
            padx=10,
            pady=10,
            font=font,
            yscrollcommand=scroll.set,
        )
        txt.pack(fill="both", expand=True)
        scroll.configure(command=txt.yview)
        txt.configure(state="disabled")
        self._text_widgets.append(txt)
        return txt

    def _open_tile_picker(
        self,
        anchor: tk.Widget,
        items: list[tuple[str, str]],
        current_value: str,
        on_select: Callable[[str], None],
        *,
        columns: int = 5,
        tile_width: int = 138,
        tile_height: int = 44,
    ) -> None:
        existing = getattr(self, "_tile_popup", None)
        if existing is not None:
            try:
                existing.destroy()
            except tk.TclError:
                pass
            self._tile_popup = None

        t = self.colors
        popup = tk.Toplevel(self.root)
        popup.overrideredirect(True)
        popup.configure(
            bg=t["card"],
            highlightbackground=t["border"],
            highlightthickness=1,
            padx=8,
            pady=8,
        )
        self._tile_popup = popup

        grid = tk.Frame(popup, bg=t["card"])
        grid.pack()

        def _close(_event: tk.Event | None = None) -> None:
            if getattr(self, "_tile_popup", None) is popup:
                self._tile_popup = None
            try:
                popup.destroy()
            except tk.TclError:
                pass

        for idx, (value, label) in enumerate(items):
            r, c = divmod(idx, columns)
            is_active = value == current_value
            btn = RoundedButton(
                grid,
                label,
                lambda v=value: (_close(), on_select(v)),
                accent=is_active,
                width=tile_width,
                height=tile_height,
                radius=4,
                parent_bg=t["card"],
            )
            btn.apply_theme(t, t["card"])
            btn.grid(row=r, column=c, padx=4, pady=4)

        popup.update_idletasks()
        pw = popup.winfo_reqwidth()
        ph = popup.winfo_reqheight()
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        x = min(max(anchor.winfo_rootx() + anchor.winfo_width() - pw, 4), max(sw - pw - 4, 4))
        y = anchor.winfo_rooty() + anchor.winfo_height() + 2
        if y + ph > sh - 8:
            y = max(anchor.winfo_rooty() - ph - 2, 4)
        popup.geometry(f"+{x}+{y}")
        popup.bind("<Escape>", _close)
        popup.bind("<FocusOut>", _close)
        popup.focus_force()

    def _show_theme_menu(self) -> None:
        items = [(name, theme_label(self.lang, name)) for name in THEMES]
        self._open_tile_picker(
            self.btn_theme,
            items,
            self.theme_name,
            self._apply_theme,
            columns=5,
            tile_width=126,
            tile_height=44,
        )

    def _button_help_kind(self, widget: tk.Widget) -> str:
        if widget in self._nav_buttons.values():
            return "nav"
        if widget is self.chk_llm_unlimited:
            return "expert"
        if isinstance(widget, tk.Checkbutton):
            return "toggle"
        if widget in {
            self.btn_lang,
            self.btn_theme,
            self.btn_model,
            self.btn_actions,
        }:
            return "menu"
        if isinstance(widget, RoundedButton) and widget._accent:
            return "run"
        return "action"

    @staticmethod
    def _widget_help_label(widget: tk.Widget) -> str:
        if isinstance(widget, RoundedButton):
            return widget._text
        text = widget.cget("text")
        return str(text) if text else widget.winfo_name()

    def _show_widget_help(
        self,
        widget: tk.Widget,
        *,
        pin: bool = False,
    ) -> None:
        self._active_help_widget = widget
        if pin:
            self._pinned_help_widget = widget
            self._pinned_help_tab = None
        kind = self._button_help_kind(widget)
        self._set_help_text(
            button_help_text(
                self.lang,
                kind,
                self._widget_help_label(widget),
            )
        )

    def _restore_help(self) -> None:
        self._active_help_widget = self._pinned_help_widget
        if self._pinned_help_widget is not None:
            self._show_widget_help(self._pinned_help_widget)
        elif self._pinned_help_tab is not None:
            notebook, tab_key = self._pinned_help_tab
            self._show_tab_help(notebook, tab_key)
        else:
            self._set_help_text(button_help_text(self.lang, "default"))

    def _tab_key(
        self,
        notebook: ttk.Notebook,
        index: int,
    ) -> str | None:
        if notebook is self.notebook:
            keys = (
                "tab_ai",
                "tab_static",
                "tab_rea",
                "tab_tools",
                "tab_folder",
                "tab_pc",
                "tab_json",
            )
        elif notebook is self.tool_results_notebook:
            keys = (
                "tool_pipeline",
                "tool_capa",
                "tool_floss",
                "tool_yara",
            )
        else:
            return None
        return keys[index] if 0 <= index < len(keys) else None

    def _tab_help_at(
        self,
        notebook: ttk.Notebook,
        x: int,
        y: int,
    ) -> str | None:
        try:
            index = int(notebook.index(f"@{x},{y}"))
        except (tk.TclError, ValueError):
            return None
        return self._tab_key(notebook, index)

    def _show_tab_help(
        self,
        notebook: ttk.Notebook,
        tab_key: str,
    ) -> None:
        del notebook
        label = self._t(tab_key)
        self._set_help_text(button_help_text(self.lang, "nav", label))

    def _pin_tab_help(
        self,
        notebook: ttk.Notebook,
        event: tk.Event,
    ) -> None:
        tab_key = self._tab_help_at(notebook, event.x, event.y)
        if tab_key is not None:
            self._pinned_help_widget = None
            self._pinned_help_tab = (notebook, tab_key)
            self._show_tab_help(notebook, tab_key)

    def _hover_help_text(
        self,
        key: tuple[str, object],
    ) -> str:
        source, value = key
        if source == "widget" and isinstance(value, tk.Widget):
            kind = self._button_help_kind(value)
            return button_help_text(
                self.lang,
                kind,
                self._widget_help_label(value),
            )
        if source == "tab" and isinstance(value, str):
            return button_help_text(
                self.lang,
                "nav",
                self._t(value),
            )
        return button_help_text(self.lang, "default")

    def _set_help_text(self, text: str) -> None:
        self._full_help_text = text
        if hasattr(self, "_hover_help"):
            self._hover_help.set_text(text)
        else:
            self.help_var.set(text)

    def _bind_button_help_widget(self, widget: tk.Widget) -> None:
        self._hover_help.register_widget(widget, widget)

    def _bind_button_help(self) -> None:
        def _walk(parent: tk.Widget) -> None:
            for child in parent.winfo_children():
                if isinstance(child, (RoundedButton, tk.Checkbutton)):
                    self._bind_button_help_widget(child)
                _walk(child)

        _walk(self.root)
        self._hover_help.register_notebook(
            self.notebook,
            lambda index: self._tab_key(self.notebook, index),
        )
        self._hover_help.register_notebook(
            self.tool_results_notebook,
            lambda index: self._tab_key(
                self.tool_results_notebook,
                index,
            ),
        )
        self._hover_help.restore()

    def _on_tab_help_motion(
        self,
        notebook: ttk.Notebook,
        event: tk.Event,
    ) -> None:
        tab_key = self._tab_help_at(notebook, event.x, event.y)
        if tab_key is not None:
            self._show_tab_help(notebook, tab_key)
        else:
            self._restore_help()

    def _show_lang_menu(self) -> None:
        self._open_tile_picker(
            self.btn_lang,
            list(SUPPORTED_LANGUAGES),
            self.lang,
            self._apply_language,
            columns=5,
            tile_width=142,
            tile_height=44,
        )

    _SUB_TO_NAV = {"vault": "locked", "ai": "tools"}

    def _select_nav_tab(self, tab_key: str) -> None:
        self._active_nav = tab_key
        nav_key = self._SUB_TO_NAV.get(tab_key, tab_key)
        for k, panel in self._sub_panels.items():
            if k == tab_key:
                panel.pack(side="left", fill="x", expand=True)
            else:
                panel.pack_forget()
        tile_views = getattr(self, "_tile_views", {})
        if tile_views:
            summary_frame = getattr(self, "_summary_frame", None)
            search_frame = getattr(self, "_search_bar_frame", None)
            if tab_key in tile_views:
                if summary_frame is not None:
                    summary_frame.pack_forget()
                if search_frame is not None:
                    search_frame.pack_forget()
                self.notebook.pack_forget()
                active_view = tile_views[tab_key]
                for view in tile_views.values():
                    if view is not active_view:
                        view.pack_forget()
                active_view.pack(fill="both", expand=True, padx=10, pady=(0, 6))
            else:
                for view in tile_views.values():
                    view.pack_forget()
                if summary_frame is not None and not summary_frame.winfo_manager():
                    summary_frame.pack(fill="x", padx=10, pady=(0, 6))
                if search_frame is not None and not search_frame.winfo_manager():
                    search_frame.pack(fill="x", padx=10, pady=(0, 4))
                if not self.notebook.winfo_manager():
                    self.notebook.pack(fill="both", expand=True, padx=10, pady=(0, 6))
        t = self.colors
        for k, nb in self._nav_buttons.items():
            nb.set_override_fill(t["accent"] if k == nav_key else None)
        if hasattr(self, "_tab_connector"):
            self.root.after_idle(self._update_tab_connector)

    def _update_tab_connector(self) -> None:
        connector = getattr(self, "_tab_connector", None)
        ribbon = getattr(self, "_ribbon_frame", None)
        nav_key = self._SUB_TO_NAV.get(getattr(self, "_active_nav", ""), getattr(self, "_active_nav", ""))
        nb = self._nav_buttons.get(nav_key)
        if connector is None or ribbon is None or nb is None:
            return
        try:
            if nb.winfo_width() <= 1 or ribbon.winfo_width() <= 1:
                return
            x = nb.winfo_rootx() - self.root.winfo_rootx() + 1
            y = ribbon.winfo_y() - 1
            w = max(nb.winfo_width() - 2, 1)
            connector.place(x=x, y=y, width=w, height=3)
            connector.lift()
        except tk.TclError:
            pass

    def _toggle_paths_panel(self) -> None:
        self._paths_visible = not self._paths_visible
        if self._paths_visible:
            self.tool_paths_frame.pack(fill="x", pady=(6, 0))
            self.btn_toggle_paths.set_text(self._t("tool_paths_hide"))
        else:
            self.tool_paths_frame.pack_forget()
            self.btn_toggle_paths.set_text(self._t("tool_paths_show"))

    def _on_llm_badge_click(self) -> None:
        self._select_nav_tab("ai")
        self.check_llm_health()

    def _apply_theme(self, theme_name: str, *, persist: bool = True) -> None:
        self.theme_name = theme_name
        t = apply_ttk_theme(self.root, theme_name)
        self.colors = t
        for w, role in self._panel_widgets:
            w.configure(bg=t[role])
            if role in ("card", "panel") and str(w.cget("highlightthickness")) != "0":
                w.configure(highlightbackground=t["accent"] if w is getattr(self, "_ribbon_frame", None) else t["border"])
        if hasattr(self, "_tab_connector"):
            self._tab_connector.configure(bg=t["card"])
            self.root.after_idle(self._update_tab_connector)
        for lbl, role, fg_key in self._labels_fg:
            lbl.configure(bg=t[role], fg=t[fg_key])
        for ent in self._entries:
            ent.configure(bg=t["input"], fg=t["fg"], insertbackground=t["fg"])
            if str(ent.cget("highlightthickness")) != "0":
                ent.configure(highlightbackground=t["border"])
        for chk in self._checks:
            chk.configure(
                bg=t["card"], fg=t["fg"], selectcolor=t["input"],
                activebackground=t["card"], activeforeground=t["fg"],
            )
        for fr in self._tab_frames:
            fr.configure(bg=t["input"])
        for txt in self._text_widgets:
            txt.configure(bg=t["input"], fg=t["fg"], insertbackground=t["fg"])
        for btn, role in self._buttons_by_parent:
            btn.apply_theme(t, t[role])
        active_nav_key = self._SUB_TO_NAV.get(self._active_nav, self._active_nav)
        for k, nb in self._nav_buttons.items():
            nb.set_override_fill(t["accent"] if k == active_nav_key else None)
        for name, tb in getattr(self, "_theme_tiles", {}).items():
            tb._accent = name == theme_name
            tb.apply_theme(t, t["bg"])
        for code, lb in getattr(self, "_lang_tiles", {}).items():
            lb._accent = code == self.lang
            lb.apply_theme(t, t["bg"])
        self._nav_buttons["theme"].set_text(self._t("theme_btn"))
        self._nav_buttons["lang"].set_text("Language")
        self._nav_buttons["help"].set_text("Help")
        if hasattr(self, "_locked_file_panel"):
            self._locked_file_panel.apply_theme(t)
        self._update_llm_badge(self._llm_ok, count=self._llm_count)
        if persist:
            self._persist_settings()

    def _apply_language(self, lang_code: str, *, persist: bool = True) -> None:
        self.lang = lang_code
        self.root.title(f"{self._t('title')} v{APP_VERSION}")
        for key, tkey in (
            ("tools", "nav_tools"),
            ("file", "nav_file"),
            ("folder", "nav_folder"),
            ("pc", "nav_pc"),
        ):
            self._nav_buttons[key].set_text(self._t(tkey))
        self._nav_buttons["hash"].set_text(self._t("btn_hash").replace(" ▾", "").strip())
        self.btn_go_ai.set_text(self._t("nav_ai"))
        self.btn_go_tools.set_text(self._t("nav_tools"))
        self.btn_folder.set_text(self._t("btn_folder"))
        self.btn_pc.set_text(self._t("btn_pc"))
        self.btn_watch.set_text(self._t("btn_watch_stop") if self._watch_active else self._t("btn_watch"))
        self.watch_status_var.set(
            self._t("watch_active").format(folder=self._watch_dir.name)
            if self._watch_active and self._watch_dir
            else ""
        )
        self._update_pipeline_action_labels()
        self.btn_stop.set_text(self._t("btn_stop"))
        self.btn_save.set_text(self._t("btn_save"))
        self.btn_clear.set_text(self._t("btn_clear"))
        self.btn_actions.set_text(self._t("btn_actions"))
        self.btn_ping.set_text(self._t("btn_ping"))
        self.chk_llm_unlimited.configure(
            text=expert_unlimited_label(lang_code)
        )
        self._restore_help()
        self._hover_help.refresh_language()
        self.btn_static_limit.set_text(self._format_static_limit_label())
        self.btn_fs.set_text(self._t("btn_fs"))
        self._nav_buttons["theme"].set_text(self._t("theme_btn"))
        self._nav_buttons["lang"].set_text("Language")
        self._nav_buttons["help"].set_text("Help")
        if hasattr(self, "_theme_ribbon_btn"):
            self._theme_ribbon_btn.set_text(self._t("theme_btn"))
        if hasattr(self, "_locked_file_panel"):
            from locked_file_manager.dialog_i18n import tr_lf

            self._nav_buttons["locked"].set_text(tr_lf(lang_code, "tab_locked"))
            if hasattr(self, "_btn_go_vault"):
                self._btn_go_vault.set_text(tr_lf(lang_code, "tab_vault"))
            if hasattr(self, "_btn_go_locked"):
                self._btn_go_locked.set_text(tr_lf(lang_code, "tab_locked"))
            self._locked_file_panel.apply_language(lang_code)
        for name, tb in getattr(self, "_theme_tiles", {}).items():
            tb.set_text(theme_label(lang_code, name))
        for code, lb in getattr(self, "_lang_tiles", {}).items():
            lb._accent = code == lang_code
            lb.apply_theme(self.colors, self.colors["bg"])

        self.lbl_target.configure(text=self._t("lbl_target"))
        self.btn_browse.set_text(self._t("btn_browse"))
        self.lbl_llm_url.configure(text=self._t("lbl_llm_url"))
        self.lbl_model.configure(text=self._t("lbl_model"))
        self.btn_ws_copy.set_text(self._t("btn_ws_copy"))
        self.btn_pc_base.set_text(self._t("btn_pc_base"))
        self.chk_gi.configure(text=self._t("chk_gitignore"))
        self.chk_src.configure(text=self._t("chk_source_only"))
        lf_win = getattr(self, "_locked_file_win", None)
        if lf_win is not None:
            try:
                if lf_win.winfo_exists():
                    lf_win.apply_language(lang_code)
            except tk.TclError:
                pass
        self.btn_diff_json.set_text(self._t("btn_diff_json"))
        _hash_short = {
            "ko": {
                "hash_save_file": "파일 기준 저장",
                "hash_save_folder": "폴더 기준 저장",
                "hash_compare": "해시 기준 비교",
                "hash_compare_fast": "빠른 비교",
                "hash_check_external": "외부 해시 대조",
                "hash_history": "검사 이력",
            },
            "en": {
                "hash_save_file": "Save File Hash",
                "hash_save_folder": "Save Folder",
                "hash_compare": "Compare Hash",
                "hash_compare_fast": "Fast Compare",
                "hash_check_external": "External Hash",
                "hash_history": "Hash History",
            },
        }.get(lang_code, {})
        for hb, tkey in self._hash_buttons:
            hb.set_text(_hash_short.get(tkey) or self._t(tkey))
        self.btn_toggle_paths.set_text(
            self._t("tool_paths_hide") if self._paths_visible else self._t("tool_paths_show")
        )
        for name, check in self._tool_checks.items():
            check.configure(text=self._t(f"tool_{name}"))
        self.btn_detect_tools.set_text(self._t("tool_detect"))
        for key, label in self.tool_setting_labels.items():
            label.configure(text=self._t(f"tool_{key}"))
        self.btn_apply_settings.set_text(self._t("tool_apply_settings"))
        self.btn_reset_settings.set_text(self._t("tool_reset_low_spec"))
        self.btn_no_limits.set_text(self._t("tool_no_limits"))
        for key, label in self.tool_path_labels.items():
            if key == "yara_rules":
                tkey = "tool_rules_dir"
            elif key == "search_root":
                tkey = "tool_path_search_root"
            else:
                tkey = f"tool_path_{key}"
            label.configure(text=self._t(tkey))
        for button in self.tool_path_buttons.values():
            button.set_text(self._t("tool_browse"))

        for key, tkey in (("format", "card_fmt"), ("packer", "card_packer"), ("risk", "card_risk"), ("sha256", "card_sha")):
            self.card_title_labels[key].configure(text=self._t(tkey))

        self.lbl_search.configure(text=self._t("lbl_search"))
        self.btn_search_prev.set_text(self._t("btn_prev"))
        self.btn_search_next.set_text(self._t("btn_next"))
        self.btn_web_view.set_text(self._t("btn_web_view"))
        self.btn_reanalyze_ai.set_text(self._t("btn_reanalyze_ai"))

        tab_keys = ("tab_ai", "tab_static", "tab_rea", "tab_tools", "tab_folder", "tab_pc", "tab_json")
        for idx, tkey in enumerate(tab_keys):
            self.notebook.tab(idx, text=self._t(tkey))
        for idx, name in enumerate(("pipeline", "capa", "floss", "yara")):
            self.tool_results_notebook.tab(idx, text=self._t(f"tool_{name}"))

        self._refresh_tool_readiness()
        self._update_llm_badge(self._llm_ok, count=self._llm_count)
        if self._last_report:
            self._render_summary_cards(self._last_report)
            if self._last_ai_notice_key:
                self._last_ai_text = self._t(self._last_ai_notice_key)
            self._set_lazy_generated(
                self.txt_ai,
                lambda r=self._last_report, rea=self._last_rea_data, txt=self._last_ai_text: self._compose_ai_tab_text(r, rea, txt),
            )
            if self.notebook.select() == str(self.txt_ai.master):
                self._load_pending_text(self.txt_ai)
            self._set_lazy_generated(
                self.txt_static,
                lambda r=self._last_report: self._format_static_detail(r),
            )
            if self.notebook.select() == str(self.txt_static.master):
                self._load_pending_text(self.txt_static)
            tools = self._last_report.get("tools") or {}
            for name in ("capa", "floss", "yara"):
                widget = self.tool_result_texts[name]
                if name in tools:
                    res = tools[name]
                    self._set_lazy_generated(
                        widget,
                        lambda n=name, d=res: format_extension_tool_display(n, d, lang=self.lang),
                    )
        else:
            self.status_var.set(self._t("status_ready"))
        if persist:
            self._persist_settings()

    def _set_text(self, widget: tk.Text, content: str) -> None:
        if hasattr(self, "_pending_tab_texts"):
            self._pending_tab_texts.pop(widget, None)
        if hasattr(self, "_text_contents"):
            self._text_contents[widget] = content
        if hasattr(self, "_generating_texts"):
            self._generating_texts.discard(widget)
        if hasattr(self, "_loading_texts"):
            self._loading_texts.discard(widget)
        gen_map = getattr(self, "_text_gen", None)
        gen = (gen_map.get(widget, 0) + 1) if gen_map is not None else 1
        if gen_map is not None:
            gen_map[widget] = gen

        widget.configure(state="normal")
        widget.delete("1.0", "end")
        if len(content) <= CHUNK_THRESHOLD:
            widget.insert("1.0", content)
            widget.configure(state="disabled")
            return
        self._loading_texts.add(widget)
        widget.insert("1.0", content[:CHUNK_SIZE])
        widget.configure(state="disabled")
        self.root.after(
            10,
            lambda w=widget, txt=content, pos=CHUNK_SIZE, g=gen: self._append_text_chunk(w, txt, pos, g),
        )

    def _append_text_chunk(self, widget: tk.Text, content: str, pos: int, gen: int) -> None:
        if self._text_gen.get(widget) != gen:
            return
        end = min(pos + CHUNK_SIZE, len(content))
        widget.configure(state="normal")
        widget.insert("end", content[pos:end])
        widget.configure(state="disabled")
        if end < len(content):
            self.root.after(
                10,
                lambda w=widget, txt=content, p=end, g=gen: self._append_text_chunk(w, txt, p, g),
            )
        else:
            self._loading_texts.discard(widget)

    def _set_lazy_text(self, widget: tk.Text, content: str) -> None:
        if self._active_text_widget() is widget:
            self._set_text(widget, content)
            return
        self._pending_tab_texts[widget] = content
        self._text_contents[widget] = content
        self._generating_texts.discard(widget)
        self._loading_texts.discard(widget)
        self._text_gen[widget] = self._text_gen.get(widget, 0) + 1

    def _set_lazy_generated(
        self, widget: tk.Text, factory: Callable[[], str]
    ) -> None:
        self._set_text(widget, "")
        self._pending_tab_texts[widget] = factory
        if self._active_text_widget() is widget:
            self._load_pending_text(widget)

    def _load_pending_text(self, widget: tk.Text) -> None:
        content = self._pending_tab_texts.pop(widget, None)
        if content is None:
            return
        if isinstance(content, str):
            self._set_text(widget, content)
            return
        self._set_text(widget, self._t("generating_placeholder"))
        generation = self._text_gen[widget]
        self._generating_texts.add(widget)
        result: queue.Queue[tuple[str | None, Exception | None]] = queue.Queue()

        def produce() -> None:
            try:
                result.put((content(), None))
            except Exception as exc:
                result.put((None, exc))

        def collect() -> None:
            if self._text_gen.get(widget) != generation:
                return
            try:
                text, error = result.get_nowait()
            except queue.Empty:
                self.root.after(25, collect)
                return
            if error is not None:
                _LOG.error("Result rendering failed: %s", error)
                self._set_text(widget, f"[결과 생성 오류: {error}]")
                messagebox.showerror("결과 표시 오류", str(error))
                return
            assert text is not None
            self._set_text(widget, text)

        threading.Thread(target=produce, daemon=True).start()
        self.root.after(25, collect)

    def _get_tab_text(self, widget: tk.Text) -> str:
        if widget in self._text_contents:
            return self._text_contents[widget].strip()
        pending = getattr(self, "_pending_tab_texts", {})
        if widget in pending and isinstance(pending[widget], str):
            return pending[widget].strip()
        return widget.get("1.0", "end").strip()

    def _active_text_widget(self) -> tk.Text | None:
        if not hasattr(self, "notebook"):
            return None
        sel = self.notebook.select()
        if not sel:
            return None
        if sel == str(self.tool_results_frame):
            sub = self.tool_results_notebook.select()
            for w in self.tool_result_texts.values():
                if str(w.master) == sub:
                    return w
            return None
        for w in (
            self.txt_ai,
            self.txt_static,
            self.txt_rea,
            self.txt_folder,
            self.txt_pc,
            self.txt_json,
        ):
            if str(w.master) == sel:
                return w
        return None

    def _on_result_tab_changed(self) -> None:
        widget = self._active_text_widget()
        if widget is not None and widget in self._pending_tab_texts:
            self._load_pending_text(widget)
        self._search_matches = []
        self._search_index = -1
        if hasattr(self, "search_count_var"):
            self.search_count_var.set("")

    def _focus_result_search(self) -> None:
        if hasattr(self, "ent_result_search"):
            self.ent_result_search.focus_set()
            self.ent_result_search.select_range(0, "end")

    def _run_tab_search(self, step: int = 1) -> None:
        widget = self._active_text_widget()
        if widget is None:
            return
        if widget in self._pending_tab_texts:
            self._load_pending_text(widget)
        if widget in self._generating_texts or widget in self._loading_texts:
            self.search_count_var.set(self._t("search_generating"))
            return
        query = self.result_search_var.get()
        matches = find_text_matches(widget, query)
        self._search_matches = matches
        if not matches:
            self._search_index = -1
            self.search_count_var.set(self._t("search_no_match") if query.strip() else "")
            return
        next_idx = 0 if self._search_index < 0 else (self._search_index + step)
        self._search_index = focus_match(widget, matches, next_idx)
        self.search_count_var.set(f"{self._search_index + 1}/{len(matches)}")

    def open_web_preview(self) -> None:
        if not self._last_report:
            messagebox.showinfo("안내", "웹으로 볼 분석 결과가 없습니다.")
            return
        try:
            out = build_web_preview(
                self._last_report, self._last_ai_text, lang=self.lang
            )
            open_in_browser(out)
            self.status_var.set(self._t("st_web_opened").format(name=out.name))
        except OSError as exc:
            _LOG.error("Web preview failed: %s", exc)
            messagebox.showerror("웹 보기 오류", f"웹 보고서를 생성하지 못했습니다:\n{exc}")

    def _set_static_analysis_limit(self) -> None:
        value = simpledialog.askinteger(
            self._t("static_limit_title"),
            self._t("static_limit_prompt"),
            initialvalue=self._static_analysis_limit_mib,
            minvalue=1,
            parent=self.root,
        )
        if value is None:
            return
        self._static_analysis_limit_mib = value
        self.static_limit_var.set(str(value))
        self.btn_static_limit.set_text(self._t("static_limit_button").format(size=value))
        self._persist_settings()
        self.status_var.set(self._t("static_limit_saved").format(size=value))

    def _apply_control_panel_settings(self, *, silent: bool = False) -> bool:
        parsed_values: list[int] = []
        for var in (
            self.capa_timeout_var,
            self.tool_timeout_var,
            self.llm_timeout_var,
            self.static_limit_var,
        ):
            raw = var.get().strip()
            try:
                num = int(raw)
            except ValueError:
                num = -1
            if num < 0:
                if not silent:
                    messagebox.showwarning(
                        self._t("tool_title"),
                        self._t("tool_settings_invalid"),
                        parent=self.root,
                    )
                return False
            parsed_values.append(num)

        capa_s, tool_s, llm_s, limit_mib = parsed_values
        self._capa_timeout_seconds = capa_s
        self._tool_timeout_seconds = tool_s
        self._llm_timeout_seconds = llm_s
        self._static_analysis_limit_mib = limit_mib
        self.btn_static_limit.set_text(self._format_static_limit_label())
        self._persist_settings()
        if not silent:
            self.status_var.set(
                self._t("tool_settings_applied").format(
                    capa=capa_s,
                    tool=tool_s,
                    llm=llm_s,
                    limit=limit_mib,
                )
            )
        return True

    def _restore_low_spec_defaults(self) -> None:
        self.capa_timeout_var.set(str(self._LOW_SPEC_CAPA_TIMEOUT_SECONDS))
        self.tool_timeout_var.set(str(self._LOW_SPEC_TOOL_TIMEOUT_SECONDS))
        self.llm_timeout_var.set(str(self._LOW_SPEC_LLM_TIMEOUT_SECONDS))
        self.static_limit_var.set(str(self._LOW_SPEC_LIMIT_MIB))
        self.llm_unlimited_var.set(False)
        for name, var in self.tool_enabled_vars.items():
            var.set(name in self._LOW_SPEC_TOOLS)
        self._update_pipeline_action_labels()
        self._apply_control_panel_settings(silent=True)
        self.status_var.set(
            self._t("tool_settings_reset").format(
                capa=self._LOW_SPEC_CAPA_TIMEOUT_SECONDS,
                tool=self._LOW_SPEC_TOOL_TIMEOUT_SECONDS,
                llm=self._LOW_SPEC_LLM_TIMEOUT_SECONDS,
                limit=self._LOW_SPEC_LIMIT_MIB,
            )
        )

    def _enable_no_limits(self) -> None:
        self.capa_timeout_var.set("0")
        self.tool_timeout_var.set("0")
        self.llm_timeout_var.set("0")
        self.static_limit_var.set("0")
        self.llm_unlimited_var.set(True)
        for var in self.tool_enabled_vars.values():
            var.set(True)
        self._update_pipeline_action_labels()
        self._apply_control_panel_settings(silent=True)
        self.status_var.set(self._t("tool_settings_no_limits"))

    def _safe_after(self, callback: Callable[[], None]) -> None:
        try:
            self.root.after(0, callback)
        except (RuntimeError, tk.TclError):
            pass

    def _show_model_menu(self) -> None:
        url = self.llm_url_var.get().strip()
        if not url:
            self._open_model_popup()
            return
        if self._model_menu_loading:
            return
        self._model_menu_loading = True
        self.btn_model.set_enabled(False)

        def _worker() -> None:
            ok, models = fetch_llm_models(url, timeout=2)

            def _finish() -> None:
                self._model_menu_loading = False
                self.btn_model.set_enabled(True)
                self._update_llm_badge(ok, models)
                self._open_model_popup()

            self._safe_after(_finish)

        threading.Thread(target=_worker, daemon=True).start()

    def _open_model_popup(self) -> None:
        t = self.colors
        menu = tk.Menu(
            self.root,
            tearoff=0,
            bg=t["panel"],
            fg=t["fg"],
            activebackground=t["accent"],
            activeforeground=t["accent_fg"],
            font=FONT_UI,
        )
        candidates = list(self._available_models)
        current = self.model_var.get().strip()
        if current and current not in candidates:
            candidates.insert(0, current)
        if not candidates:
            menu.add_command(label=self._t("model_none_hint"), state="disabled")
        else:
            for name in candidates:
                menu.add_command(label=name, command=lambda n=name: self._select_model(n))
        x = self.btn_model.winfo_rootx()
        y = self.btn_model.winfo_rooty() + self.btn_model.winfo_height()
        menu.tk_popup(x, y)

    def _select_model(self, name: str) -> None:
        self.model_var.set(name)
        self._persist_settings()

    def browse_file(self) -> None:
        selected = filedialog.askopenfilename(
            title=self._t("dlg_browse_title"),
            filetypes=[
                (self._t("filter_all"), "*.*"),
                (self._t("filter_exec_script"), "*.exe *.dll *.sys *.ps1 *.bat *.cmd *.vbs *.js *.py"),
                (self._t("filter_config_log"), "*.json *.jsonl *.yaml *.yml *.log *.txt"),
            ],
        )
        if selected:
            self.file_var.set(selected)
            self.status_var.set(self._t("st_selected").format(path=selected))

    def browse_tool_executable(self, name: str) -> None:
        selected = filedialog.askopenfilename(
            title=f"{name.upper()} 실행 파일 선택",
            filetypes=[("실행 파일", "*.exe"), ("모든 파일", "*.*")],
        )
        if selected:
            self.tool_path_vars[name].set(selected)
            self._refresh_tool_readiness()
            self._persist_settings()
            self.status_var.set(self._t("st_tool_saved").format(tool=name.upper()))

    def browse_yara_rules(self) -> None:
        selected = filedialog.askdirectory(title="YARA 룰 폴더 선택")
        if selected:
            self.yara_rules_path_var.set(selected)
            self._refresh_tool_readiness()
            self._persist_settings()
            self.status_var.set(self._t("st_yara_saved"))

    def browse_repository_search_root(self) -> None:
        selected = filedialog.askdirectory(title="도구 저장소가 들어 있는 상위 폴더 선택")
        if selected:
            self.tool_search_root_var.set(selected)
            self.auto_detect_tools()

    def _refresh_tool_readiness(self) -> None:
        exec_paths = {name: var.get().strip() for name, var in self.tool_path_vars.items()}
        readiness = inspect_tool_readiness(exec_paths, self.yara_rules_path_var.get().strip())
        short_labels = {
            "decepticon": "Dec",
            "rea": "REA",
            "capa": "CAPA",
            "floss": "FLOSS",
            "yara": "YARA",
        }
        parts = []
        for n in ALL_PIPELINE_TOOLS:
            info = readiness[n]
            state_txt = (
                self._t("readiness_ready")
                if info["status"] == "ready"
                else self._t("readiness_missing")
            )
            if n == "yara" and info["status"] == "ready" and info.get("rule_count"):
                state_txt = f"{state_txt}({info['rule_count']})"
            parts.append(f"{short_labels[n]}:{state_txt}")
        self.tool_readiness_var.set(" | ".join(parts))

    def _compose_ai_tab_text(
        self,
        report: dict,
        rea_data: dict | None,
        ai_text: str,
    ) -> str:
        guidance = build_actionable_guidance(report, rea_data, lang=self.lang)
        body = (ai_text or "").strip()
        if body:
            return f"{guidance}\n\n{self._t('llm_summary_header')}\n{body}"
        return guidance

    def open_locked_file_manager(self) -> None:
        from locked_file_manager.dialog import open_locked_file_dialog
        from locked_file_manager.safety import get_app_root

        raw = str(
            (self._last_report or {}).get("file") or self.file_var.get() or ""
        ).strip().strip('"')
        initial = Path(raw) if raw else None
        panel = getattr(self, "_locked_file_panel", None)
        if panel is not None:
            panel.update_llm_context(
                self.llm_url_var.get().strip(),
                self.model_var.get().strip(),
                self._last_report,
            )
            if initial is not None:
                panel.set_target_file(initial, run_diagnose=True)
            self._select_nav_tab("locked")
            return
        self._locked_file_win = open_locked_file_dialog(
            self.root,
            initial_file=initial,
            colors=self.colors,
            app_dir=get_app_root(),
            btn_cls=RoundedButton,
            font_ui=FONT_UI,
            font_mono=FONT_MONO,
            llm_url=self.llm_url_var.get().strip(),
            llm_model=self.model_var.get().strip(),
            lang=self.lang,
            triage_report=self._last_report,
            on_open_pc_audit=lambda: self._select_nav_tab("pc"),
        )

    def _show_actions_menu(self) -> None:
        t = self.colors
        menu = tk.Menu(
            self.root,
            tearoff=0,
            bg=t["panel"],
            fg=t["fg"],
            activebackground=t["accent"],
            activeforeground=t["accent_fg"],
            font=FONT_UI,
        )
        menu.add_command(label=self._t("act_reanalyze_ai"), command=self.reanalyze_ai_only)
        menu.add_separator()
        menu.add_command(label=self._t("act_copy_sha"), command=self.copy_sha256)
        menu.add_command(label=self._t("act_vt_lookup"), command=self.open_virustotal_lookup)
        menu.add_command(label=self._t("act_copy_ai"), command=self.copy_ai_summary)
        menu.add_command(label=self._t("act_copy_ioc"), command=self.copy_unified_iocs)
        menu.add_separator()
        menu.add_command(label=self._t("act_extract_audit"), command=self.extract_and_audit_archive)
        menu.add_command(label=self._t("act_open_loc"), command=self.open_target_location)
        menu.add_command(
            label=self._t("btn_locked_file"),
            command=self.open_locked_file_manager,
        )
        menu.add_command(label=self._t("act_load_json"), command=self.load_saved_json_report)

        hist_menu = tk.Menu(
            menu,
            tearoff=0,
            bg=t["panel"],
            fg=t["fg"],
            activebackground=t["accent"],
            activeforeground=t["accent_fg"],
            font=FONT_UI,
        )
        history = load_recent_history()
        if not history:
            hist_menu.add_command(label=self._t("act_recent_empty"), state="disabled")
        else:
            for idx, item in enumerate(history):
                label = f"{item.get('timestamp', '')} — {Path(str(item.get('file') or '-')).name}"
                hist_menu.add_command(
                    label=label,
                    command=lambda entry=item: self._load_history_entry(entry),
                )
        menu.add_cascade(label=self._t("act_recent_hist"), menu=hist_menu)

        sha = str((self._last_report or {}).get("sha256") or "")
        trusted_label = (
            self._t("act_trust_remove")
            if sha and is_trusted_hash(sha)
            else self._t("act_trust_add")
        )
        menu.add_separator()
        menu.add_command(label=trusted_label, command=self.toggle_current_trusted_hash)
        pub_thumb, _pub_subj = extract_verified_authenticode_thumbprint(self._last_report or {})
        if pub_thumb:
            pub_label = (
                self._t("act_pub_trust_remove")
                if is_trusted_publisher(self._last_report or {})
                else self._t("act_pub_trust_add")
            )
            menu.add_command(label=pub_label, command=self.toggle_current_trusted_publisher)
        licensed, _ = is_web_export_licensed()
        lic_label = self._t("act_web_license_on" if licensed else "act_web_license_free")
        menu.add_separator()
        menu.add_command(label=lic_label, command=self.manage_web_export_license)

        x = self.btn_actions.winfo_rootx()
        y = self.btn_actions.winfo_rooty() + self.btn_actions.winfo_height()
        menu.tk_popup(x, y)

    def _copy_to_clipboard(self, text: str, label: str) -> None:
        if not text.strip():
            messagebox.showinfo("안내", f"복사할 {label} 내용이 없습니다.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status_var.set(self._t("st_copied").format(label=label))

    def copy_sha256(self) -> None:
        sha = str((self._last_report or {}).get("sha256") or "")
        self._copy_to_clipboard(sha, "SHA-256")

    def copy_ai_summary(self) -> None:
        self._copy_to_clipboard(self.txt_ai.get("1.0", "end").strip(), "안내/AI 요약")

    def copy_unified_iocs(self) -> None:
        if not self._last_report:
            messagebox.showinfo("안내", "먼저 분석을 실행하세요.")
            return
        self._copy_to_clipboard(format_unified_iocs_text(self._last_report), "통합 IOC")

    def open_target_location(self) -> None:
        raw = str((self._last_report or {}).get("file") or self.file_var.get()).strip().strip('"')
        if not raw:
            messagebox.showinfo("안내", "대상 파일 경로가 없습니다.")
            return
        target = Path(raw)
        if not target.exists():
            messagebox.showerror("오류", f"경로를 찾을 수 없습니다:\n{target}")
            return
        if os.name == "nt":
            subprocess.Popen(["explorer", f"/select,{target.resolve()}"])
        else:
            messagebox.showinfo("위치", str(target.resolve().parent))
        self.status_var.set(self._t("st_opened_loc").format(name=target.name))

    def reanalyze_ai_only(self) -> None:
        if self._busy:
            return
        if not self._last_report:
            messagebox.showinfo("안내", "먼저 정적 분석 또는 점검을 실행하세요.")
            return
        llm_url = self.llm_url_var.get().strip()
        model = self.model_var.get().strip()
        if not llm_url or not model:
            messagebox.showwarning("안내", "'설정 · AI' 탭에서 LLM URL과 모델명을 입력하세요.")
            self._select_nav_tab("ai")
            return
        report = self._last_report
        lang = self.lang
        unlimited = bool(self.llm_unlimited_var.get())
        self._apply_control_panel_settings(silent=True)
        llm_timeout = self._llm_timeout_seconds
        self._set_busy(True)
        self.status_var.set(self._t("st_reanalyze").format(model=model))

        def _worker() -> None:
            try:
                if "items" in report:
                    ai_text = query_folder_audit_llm(
                        report,
                        base_url=llm_url,
                        model=model,
                        timeout=llm_timeout,
                        lang=lang,
                        unlimited=unlimited,
                    )
                elif report.get("kind") == "local_pc_audit":
                    ai_text = query_pc_audit_llm(
                        report,
                        base_url=llm_url,
                        model=model,
                        timeout=llm_timeout,
                        lang=lang,
                        unlimited=unlimited,
                    )
                else:
                    streamed: list[str] = []
                    header = f"{self._t('llm_summary_header')}\n"
                    self._safe_after(lambda: (self.notebook.select(self.txt_ai.master), self._set_text(self.txt_ai, header)))

                    def _on_chunk(piece: str) -> None:
                        streamed.append(piece)
                        if len(streamed) <= 3 or len(streamed) % 4 == 0:
                            snapshot = header + "".join(streamed)
                            self._safe_after(lambda s=snapshot: self._set_text(self.txt_ai, s))

                    ai_text = query_local_llm(
                        report,
                        base_url=llm_url,
                        model=model,
                        timeout=llm_timeout,
                        lang=lang,
                        unlimited=unlimited,
                        on_chunk=_on_chunk,
                    )
                self._safe_after(lambda t=ai_text: self._apply_ai_reanalysis(t))
            except Exception as exc:  # noqa: BLE001
                self._safe_after(lambda e=exc: self._on_error(str(e)))

        threading.Thread(target=_worker, daemon=True).start()

    def _apply_ai_reanalysis(self, ai_text: str) -> None:
        self._last_ai_text = ai_text
        self._last_ai_notice_key = None
        if self._last_report:
            self._set_text(
                self.txt_ai,
                self._compose_ai_tab_text(self._last_report, getattr(self, "_last_rea_data", None), ai_text),
            )
            record_recent_history(self._last_report, ai_text)
        self.notebook.select(self.txt_ai.master)
        self.status_var.set(self._t("st_reanalyze_done"))
        self._set_busy(False)

    def load_saved_json_report(self) -> None:
        if self._busy:
            return
        selected = filedialog.askopenfilename(
            title="저장된 분석 JSON 불러오기",
            filetypes=[("JSON 파일", "*.json"), ("모든 파일", "*.*")],
        )
        if not selected:
            return
        try:
            raw = json.loads(Path(selected).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("불러오기 오류", f"JSON을 읽지 못했습니다:\n{exc}")
            return
        if isinstance(raw, dict) and "report" in raw and isinstance(raw["report"], dict):
            report = raw["report"]
            ai_summary = str(raw.get("ai_summary") or "")
        elif isinstance(raw, dict):
            report = raw
            ai_summary = ""
        else:
            messagebox.showerror("불러오기 오류", "지원되지 않는 JSON 형식입니다.")
            return
        self._restore_report_view(report, ai_summary, source_path=Path(selected))
        self.status_var.set(self._t("st_loaded_json").format(name=Path(selected).name))

    def _load_history_entry(self, entry: dict) -> None:
        if self._hash_comparison_active():
            messagebox.showinfo(
                "이력 안내", "해시 비교가 끝난 후 이력을 불러오세요."
            )
            return
        report = entry.get("report")
        if not isinstance(report, dict):
            return
        self._restore_report_view(report, str(entry.get("ai_summary") or ""))
        self.status_var.set(self._t("st_loaded_hist").format(name=Path(str(entry.get('file') or '-')).name))

    def _restore_report_view(
        self, report: dict, ai_summary: str, *, source_path: Path | None = None
    ) -> None:
        kind = report.get("kind")
        if kind == "file_integrity_baseline" or report.get("format") == "static-triage-hash-baseline":
            self._render_hash_baseline(report, source_path or Path("(불러온 기준)"))
        elif kind == "file_integrity_comparison":
            self._render_hash_comparison(report)
        elif kind == "file_integrity_external_hash":
            self._render_external_hash_result(report)
        elif "items" in report:
            self._render_folder_audit(report, ai_summary)
        elif report.get("kind") == "local_pc_audit":
            self._render_pc_audit(report, ai_summary)
        else:
            if report.get("file"):
                self.file_var.set(str(report["file"]))
            rea_data = report.get("rea") if isinstance(report.get("rea"), dict) else {"available": False}
            self._render_results(report, rea_data, ai_summary, record_history=False)

    def toggle_current_trusted_hash(self) -> None:
        sha = str((self._last_report or {}).get("sha256") or "")
        if not sha:
            messagebox.showinfo("안내", "SHA-256 해시가 있는 파일 분석 결과가 필요합니다.")
            return
        label = Path(str(self._last_report.get("file") or "")).name
        added = toggle_trusted_hash(sha, label=label)
        self.status_var.set(
            f"신뢰 파일 예외 {'등록' if added else '해제'}됨: {sha[:12]}..."
        )
        if self._last_report and "items" not in self._last_report and self._last_report.get("kind") != "local_pc_audit":
            self._render_results(
                self._last_report,
                getattr(self, "_last_rea_data", {"available": False}),
                self._last_ai_text,
                record_history=False,
            )

    def toggle_current_trusted_publisher(self) -> None:
        report = self._last_report or {}
        thumb, subj = extract_verified_authenticode_thumbprint(report)
        if not thumb:
            messagebox.showinfo("안내", "유효성이 검증된 Authenticode 서명 정보가 필요합니다.")
            return
        added = toggle_trusted_publisher(thumb, subject=subj)
        self.status_var.set(
            f"신뢰 서명자 예외 {'등록' if added else '해제'}됨: {subj or thumb[:12]}"
        )
        if report and "items" not in report and report.get("kind") != "local_pc_audit":
            self._render_results(
                report,
                getattr(self, "_last_rea_data", {"available": False}),
                self._last_ai_text,
                record_history=False,
            )

    def open_virustotal_lookup(self) -> None:
        import webbrowser

        sha = str((self._last_report or {}).get("sha256") or "").strip().lower()
        if not sha:
            messagebox.showinfo("안내", "SHA-256 해시가 있는 파일 분석 결과가 필요합니다.")
            return
        webbrowser.open(f"https://www.virustotal.com/gui/file/{sha}")

    def extract_and_audit_archive(self) -> None:
        if self._busy:
            return
        raw_path = str((self._last_report or {}).get("file") or self.file_var.get() or "").strip().strip('"')
        if not raw_path:
            messagebox.showwarning("안내", "먼저 추출할 설치기 또는 압축 파일을 선택하세요.")
            return
        src = Path(raw_path)
        if not src.is_file():
            messagebox.showerror("오류", f"파일을 찾을 수 없습니다:\n{src}")
            return
        self._set_busy(True)
        self.status_var.set(self._t("st_extracting").format(name=src.name))
        cancel_event = threading.Event()
        self._cancel_event = cancel_event

        def _worker() -> None:
            res = extract_archive_for_inspection(src, cancel_event=cancel_event)

            def _done() -> None:
                self._cancel_event = None
                self._set_busy(False)
                st = res.get("status")
                if st == "cancelled":
                    self._finish_hash_cancelled()
                    return
                if st != "ok":
                    messagebox.showwarning("추출 안내", str(res.get("summary") or "추출에 실패했습니다."))
                    self.status_var.set(str(res.get("summary") or "추출 실패"))
                    return
                extract_dir = Path(str(res["extract_dir"]))
                self.status_var.set(
                    f"비실행 추출 완료 ({res.get('extracted_files', 0)}개 파일): {extract_dir}"
                )
                self.start_folder_audit(target_dir=extract_dir)

            self._safe_after(_done)

        threading.Thread(target=_worker, daemon=True).start()

    def auto_detect_tools(self) -> None:
        search_root = self.tool_search_root_var.get().strip()
        try:
            repositories = discover_tool_repositories(search_root or None)
        except FileNotFoundError as exc:
            messagebox.showerror(self._t("tool_title"), str(exc))
            return
        self.tool_repo_dirs.update(repositories)
        configure_analysis_repositories(self.tool_repo_dirs)
        discovered = discover_tool_executables(None, self.tool_repo_dirs)
        for name in ("capa", "floss", "yara"):
            current = self.tool_path_vars[name].get().strip()
            if name in discovered and (not current or not Path(current).is_file()):
                self.tool_path_vars[name].set(discovered[name])
        self.tool_repo_status_var.set(self._format_repository_status())
        self._refresh_tool_readiness()
        self._persist_settings()
        self.status_var.set(
            self._t("tool_detected").format(
                repos=len(self.tool_repo_dirs),
                repo_total=len(ANALYSIS_REPOSITORY_NAMES),
                found=len(discovered),
                total=3,
            )
        )

    def run_selected_tools(self) -> None:
        self.start_analysis(use_llm=False)

    def cancel_current_analysis(self) -> None:
        if self._cancel_event is not None and not self._cancel_event.is_set():
            self._cancel_event.set()
            self.status_var.set(self._t("st_stop_req"))

    def check_llm_health(self) -> None:
        url = self.llm_url_var.get().strip()
        self._persist_settings()

        def _worker() -> None:
            ok, models = fetch_llm_models(url, timeout=3)
            self._safe_after(lambda: self._update_llm_badge(ok, models))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_llm_unlimited_toggle(self) -> None:
        self._persist_settings()

    def _update_llm_badge(self, ok: bool, models: list[str] | None = None, *, count: int = 0) -> None:
        self._llm_ok = ok
        t = self.colors
        if ok:
            if models is not None:
                self._available_models = list(models)
                if models:
                    current = self.model_var.get().strip()
                    if not current or (len(models) == 1 and current not in models):
                        self.model_var.set(models[0])
                        self._persist_settings()
                    self._llm_count = len(models)
                else:
                    self._llm_count = 0
            elif count:
                self._llm_count = count
            suffix = f" ({self._llm_count})" if self._llm_count else ""
            self.llm_badge.configure(text=f"{self._t('llm_ok')}{suffix}", bg=t["success"], fg="#ffffff")
        else:
            if models is not None:
                self._available_models = []
            self._llm_count = 0
            self.llm_badge.configure(text=self._t("llm_fail"), bg=t["warn"], fg="#ffffff")

    def _set_busy(self, busy: bool, *, cancellable: bool = True) -> None:
        self._busy = busy
        self.btn_folder.set_enabled(not busy)
        for hb, _tkey in getattr(self, "_hash_buttons", []):
            hb.set_enabled(not busy)
        self.btn_pc.set_enabled(not busy)
        self.btn_static.set_enabled(not busy)
        self.btn_ai.set_enabled(not busy)
        if hasattr(self, "btn_ws_copy"):
            self.btn_ws_copy.set_enabled(not busy)
        if hasattr(self, "btn_static_limit"):
            self.btn_static_limit.set_enabled(not busy)
        if hasattr(self, "btn_reanalyze_ai"):
            self.btn_reanalyze_ai.set_enabled((not busy) and bool(self._last_report))
        if hasattr(self, "btn_stop"):
            self.btn_stop.set_enabled(busy and cancellable)
        if hasattr(self, "btn_detect_tools"):
            self.btn_detect_tools.set_enabled(not busy)
            if hasattr(self, "btn_apply_settings"):
                self.btn_apply_settings.set_enabled(not busy)
            if hasattr(self, "btn_reset_settings"):
                self.btn_reset_settings.set_enabled(not busy)
            if hasattr(self, "btn_no_limits"):
                self.btn_no_limits.set_enabled(not busy)
            for button in self.tool_path_buttons.values():
                button.set_enabled(not busy)
            for entry in self.tool_path_entries.values():
                entry.configure(state=tk.DISABLED if busy else tk.NORMAL)
            for check in self._tool_checks.values():
                check.configure(state=tk.DISABLED if busy else tk.NORMAL)
        if hasattr(self, "chk_llm_unlimited"):
            self.chk_llm_unlimited.configure(
                state=tk.DISABLED if busy else tk.NORMAL
            )

    def start_pc_audit(self) -> None:
        if self._busy:
            return
        self._set_busy(True, cancellable=False)
        self.status_var.set(self._t("st_pc_auditing"))
        llm_url = self.llm_url_var.get().strip()
        model = self.model_var.get().strip()
        lang = self.lang
        unlimited = bool(self.llm_unlimited_var.get())
        analysis_limit = self._effective_analysis_limit_bytes()

        def _worker() -> None:
            try:
                pc_audit = inspect_local_pc(max_analysis_bytes=analysis_limit)
                self._record_pc_audit_history(pc_audit)
                ai_summary = ""
                if llm_url and self._llm_ok and model:
                    self.root.after(
                        0,
                        lambda m=model: self.status_var.set(self._t("st_pc_llm").format(model=m)),
                    )
                    ai_summary = query_pc_audit_llm(
                        pc_audit,
                        base_url=llm_url,
                        model=model,
                        timeout=self._llm_timeout_seconds,
                        lang=lang,
                        unlimited=unlimited,
                    )
                self.root.after(0, lambda: self._render_pc_audit(pc_audit, ai_summary))
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, lambda e=exc: self._on_error(str(e)))

        threading.Thread(target=_worker, daemon=True).start()

    def _record_pc_audit_history(self, pc_audit: dict) -> None:
        downloads = pc_audit.get("recent_downloads", [])
        hashes = [
            {
                "path": item.get("path", ""),
                "sha256": item.get("sha256", ""),
                "sha512": item.get("sha512", ""),
                "size_bytes": item.get("size_bytes"),
                "mtime_ns": item.get("mtime_ns"),
                "result": item.get("flags", []),
            }
            for item in downloads
            if item.get("sha256") and item.get("sha512")
        ]
        diff = diff_pc_baseline(pc_audit)
        try:
            record_hash_check({
                "operation": "pc_audit",
                "target_path": "local_pc",
                "algorithm": "SHA-256 + SHA-512",
                "algorithms": ["SHA-256", "SHA-512"],
                "hashes": hashes,
                "result": {
                    "exposed_ports_count": pc_audit.get("exposed_ports_count", 0),
                    "downloads_scanned": len(downloads),
                    "downloads_hashed": len(hashes),
                    "has_baseline": diff.get("has_baseline", False),
                    "new_exposed_ports": len(diff.get("new_exposed_ports", [])),
                    "new_startup_entries": (
                        len(diff.get("new_startup_registry", []))
                        + len(diff.get("new_startup_files", []))
                    ),
                },
            })
        except OSError as exc:
            self.root.after(0, lambda e=exc: self._notify_hash_history_error(e))

    def _notify_hash_history_error(self, error: OSError) -> None:
        _LOG.error("Could not save hash check history: %s", error)
        messagebox.showwarning(
            "검사 이력 저장 오류",
            f"검사 결과는 완료되었지만 이력 파일을 저장하지 못했습니다:\n{error}",
        )

    def _render_pc_audit(self, pc_audit: dict, ai_summary: str = "") -> None:
        self._last_report = pc_audit
        self._last_ai_text = ai_summary
        diff = diff_pc_baseline(pc_audit)
        pc_audit["baseline_diff"] = diff

        lines: list[str] = [
            "=== 내 PC 읽기 전용 빠른 점검 ===",
            (
                f"전체 리스닝 포트: {pc_audit['listening_ports_total']}개 | "
                f"외부 바인딩 포트(0.0.0.0/::): {pc_audit['exposed_ports_count']}개 | "
                f"시작 레지스트리: {len(pc_audit['startup_registry'])}개 | "
                f"Startup 파일: {len(pc_audit['startup_files'])}개"
            ),
            "",
        ]

        if diff.get("has_baseline"):
            lines.append("=== [0] 기준선 대비 변경분 ===")
            new_p = diff.get("new_exposed_ports", [])
            new_r = diff.get("new_startup_registry", [])
            new_f = diff.get("new_startup_files", [])
            new_t = diff.get("new_scheduled_tasks", [])
            if not (new_p or new_r or new_f or new_t):
                lines.append("  ✅ 기준선 대비 새로 추가된 외부 포트 / 시작프로그램 / 예약 작업 없음")
            else:
                for p in new_p:
                    lines.append(f"  ⚠️ [신규 외부 포트] {p}")
                for r in new_r:
                    lines.append(f"  ⚠️ [신규 시작 레지스트리] {r}")
                for f in new_f:
                    lines.append(f"  ⚠️ [신규 Startup 파일] {f}")
                for t in new_t:
                    lines.append(f"  ⚠️ [신규 예약 작업] {t}")
            lines.append("")
        else:
            lines.append("=== [0] 기준선 미설정 (우측 'PC 기준선 저장' 클릭 시 다음 점검부터 변경분만 비교) ===\n")

        lines.append("=== [1] 외부 바인딩 포트 (0.0.0.0 / ::) ===")
        for p in pc_audit.get("exposed_ports", []):
            lines.append(
                f"  :{p.get('port'):<6} ({p.get('address')})  PID={p.get('pid')}  {p.get('process') or '-'}"
            )
        if not pc_audit.get("exposed_ports"):
            lines.append("  - 외부 바인딩 포트 없음")

        lines.append("\n=== [2] 시작프로그램 (레지스트리 Run + Startup 폴더) ===")
        for r in pc_audit.get("startup_registry", []):
            lines.append(f"  [{r['hive']}] {r['name']} -> {r['command']}")
        for f in pc_audit.get("startup_files", []):
            lines.append(f"  [Startup] {f['name']} -> {f['path']}")

        lines.append("\n=== [3] Downloads 최근 실행/스크립트 파일 ===")
        for d in pc_audit.get("recent_downloads", []):
            lines.append(
                f"  {', '.join(d['flags']):<22} risk={d['risk_score']:<3} {d['size_bytes']:>10}B  {d['name']}"
            )
            if d.get("sha256"):
                lines.append(f"      SHA-256: {d['sha256']}")
                if d.get("sha512"):
                    lines.append(f"      SHA-512: {d['sha512']}")

        lines.append("\n=== [4] 서드파티 예약 작업 (Task Scheduler) ===")
        for t in pc_audit.get("scheduled_tasks", []):
            lines.append(f"  [{t.get('state')}] {t.get('path')}{t.get('name')} -> {t.get('action')}")
        if not pc_audit.get("scheduled_tasks"):
            lines.append("  - 활성 서드파티 예약 작업 없음")

        lines.append("\n=== [5] 방화벽 인바운드 허용 규칙 (상위 30건) ===")
        for fw in pc_audit.get("firewall_inbound_allow", []):
            lines.append(f"  [{fw.get('profile')}] {fw.get('name')}")

        self._set_text(
            self.txt_ai,
            self._compose_ai_tab_text(
                pc_audit, None, ai_summary or "[LLM 미연결 — 내 PC 점검 표만 생성되었습니다.]"
            ),
        )
        self._set_text(self.txt_pc, "\n".join(lines))
        self._set_text(self.txt_json, json.dumps(pc_audit, ensure_ascii=False, indent=2))
        self.notebook.select(self.txt_pc.master)
        self.status_var.set(
            f"내 PC 점검 완료: 외부 포트 {pc_audit['exposed_ports_count']}개, 시작항목 {len(pc_audit['startup_registry']) + len(pc_audit['startup_files'])}개"
        )
        self._cancel_event = None
        self._set_busy(False)
        self.check_llm_health()

    def copy_to_decepticon_workspace(self) -> None:
        if self._busy:
            return
        raw_path = self.file_var.get().strip().strip('"')
        if not raw_path:
            messagebox.showwarning("안내", "먼저 대상 파일을 선택하세요.")
            return
        src = Path(raw_path)
        if not src.is_file():
            messagebox.showerror("오류", f"파일을 찾을 수 없습니다:\n{src}")
            return
        ws = Path.home() / ".decepticon" / "workspace"
        dst = ws / src.name
        cancel_event = threading.Event()
        self._cancel_event = cancel_event
        self._set_busy(True)
        self.status_var.set(self._t("st_ws_copying").format(name=src.name))

        def _worker() -> None:
            temporary: Path | None = None
            try:
                ws.mkdir(parents=True, exist_ok=True)
                source_hashes, source_size, source_mtime = _hash_file_digests(
                    src, cancel_event
                )
                source_sha256 = source_hashes["SHA-256"]
                source_sha512 = source_hashes["SHA-512"]
                temporary = ws / f".{dst.name}.copying-{threading.get_ident()}"
                with src.open("rb") as source, temporary.open("wb") as target:
                    while True:
                        if cancel_event.is_set():
                            raise InterruptedError("Workspace copy cancelled.")
                        chunk = source.read(1024 * 1024)
                        if not chunk:
                            break
                        target.write(chunk)
                    target.flush()
                    os.fsync(target.fileno())
                shutil.copystat(src, temporary)
                if cancel_event.is_set():
                    raise InterruptedError("Workspace copy cancelled.")
                os.replace(temporary, dst)
                temporary = None
                copied_hashes, copied_size, copied_mtime = _hash_file_digests(
                    dst, cancel_event
                )
                copied_sha256 = copied_hashes["SHA-256"]
                copied_sha512 = copied_hashes["SHA-512"]

                prior_check: dict | None = None
                report = self._last_report or {}
                report_path = report.get("file") or (
                    report.get("root")
                    if report.get("kind") in {
                        "file_integrity_baseline",
                        "file_integrity_comparison",
                        "file_integrity_external_hash",
                    }
                    else ""
                )
                if report_path and Path(str(report_path)).resolve() == src.resolve():
                    if report.get("kind") == "file_integrity_external_hash":
                        prior_check = {
                            "kind": report["kind"],
                            "algorithm": report.get("algorithm"),
                            "expected_hash": report.get("expected_hash"),
                            "sha256": report.get("sha256"),
                            "sha512": report.get("sha512"),
                            "matches": report.get("matches"),
                        }
                    elif report.get("kind") == "file_integrity_baseline":
                        prior_check = {
                            "kind": report["kind"],
                            "algorithm": " + ".join(
                                report.get("algorithms", ["SHA-256"])
                            ),
                            "baseline_sha256": (report.get("files") or {}).get(".", {}).get("sha256"),
                            "baseline_sha512": (report.get("files") or {}).get(".", {}).get("sha512"),
                        }
                    elif report.get("kind") == "file_integrity_comparison":
                        prior_check = {
                            "kind": report["kind"],
                            "algorithm": report.get("algorithm", "SHA-256"),
                            "modified": report.get("modified", []),
                        }
                    else:
                        prior_check = {
                            "kind": "file_triage",
                            "algorithm": " + ".join(
                                report.get("hash_algorithms", ["SHA-256"])
                            ),
                            "sha256": report.get("sha256", ""),
                            "sha512": report.get("sha512", ""),
                            "severity": compute_overall_triage_summary(report)["severity"],
                        }
                if prior_check is None and report.get("root") and (
                    "items" in report or isinstance(report.get("files"), dict)
                ):
                    try:
                        report_root = Path(str(report["root"])).resolve()
                        relative_path = src.resolve().relative_to(report_root).as_posix()
                    except (OSError, ValueError):
                        relative_path = ""
                    if relative_path:
                        report_item = next(
                            (
                                item
                                for item in report.get("items", [])
                                if str(item.get("rel_path", "")).replace("\\", "/")
                                == relative_path
                            ),
                            None,
                        )
                        snapshot_item = (report.get("files") or {}).get(relative_path)
                        item = report_item or snapshot_item
                        if item:
                            prior_hash = item.get("sha256", "")
                            prior_sha512 = item.get("sha512", "")
                            prior_check = {
                                "kind": report.get("kind", "folder_audit"),
                                "algorithm": " + ".join(
                                    report.get(
                                        "hash_algorithms",
                                        ["SHA-256", "SHA-512"],
                                    )
                                ),
                                "sha256": prior_hash,
                                "sha512": prior_sha512,
                                "matches_copied_file": (
                                    prior_hash == copied_sha256
                                    and (
                                        not prior_sha512
                                        or prior_sha512 == copied_sha512
                                    )
                                ),
                                "result": item.get("flags")
                                or next(
                                    (
                                        change.get("change_type", "content_changed")
                                        for change in report.get("modified", [])
                                        if str(change.get("rel_path", "")).replace("\\", "/")
                                        == relative_path
                                    ),
                                    "same"
                                    if prior_hash == copied_sha256
                                    and (
                                        not prior_sha512
                                        or prior_sha512 == copied_sha512
                                    )
                                    else "changed",
                                ),
                            }

                metadata = {
                    "operation": "workspace_copy",
                    "source_path": str(src.resolve()),
                    "copied_path": str(dst.resolve()),
                    "algorithm": "SHA-256 + SHA-512",
                    "algorithms": ["SHA-256", "SHA-512"],
                    "source_sha256": source_sha256,
                    "source_sha512": source_sha512,
                    "copied_sha256": copied_sha256,
                    "copied_sha512": copied_sha512,
                    "source_size_bytes": source_size,
                    "copied_size_bytes": copied_size,
                    "source_mtime_ns": source_mtime,
                    "copied_mtime_ns": copied_mtime,
                    "copy_matches_source": (
                        source_sha256 == copied_sha256
                        and source_sha512 == copied_sha512
                    ),
                    "prior_check": prior_check,
                }
                sidecar = dst.with_name(f"{dst.name}.integrity.json")
                write_atomic_bytes(
                    sidecar,
                    json.dumps(metadata, ensure_ascii=False, indent=2).encode("utf-8"),
                )
                if (
                    isinstance(report, dict)
                    and str(report.get("sha256") or "").lower() == source_sha256.lower()
                ):
                    triage_handoff = dst.with_name(f"{dst.name}.triage.json")
                    write_atomic_bytes(
                        triage_handoff,
                        json.dumps(
                            {
                                "report": report,
                                "ai_summary": self._last_ai_text,
                            },
                            ensure_ascii=False,
                            indent=2,
                        ).encode("utf-8"),
                    )
                record_hash_check({
                    "operation": "workspace_copy",
                    "target_path": str(src.resolve()),
                    "algorithm": "SHA-256 + SHA-512",
                    "algorithms": ["SHA-256", "SHA-512"],
                    "sha256": copied_sha256,
                    "sha512": copied_sha512,
                    "snapshot": {
                        "target_type": "file",
                        "root": str(src.resolve()),
                        "files": {
                            ".": {
                                "sha256": copied_sha256,
                                "sha512": copied_sha512,
                                "size_bytes": copied_size,
                                "mtime_ns": copied_mtime,
                            }
                        },
                    },
                    "result": {
                        "copy_matches_source": (
                            source_sha256 == copied_sha256
                            and source_sha512 == copied_sha512
                        ),
                        "prior_check": prior_check,
                    },
                })
                self.root.after(
                    0,
                    lambda: self._finish_workspace_copy(
                        dst,
                        sidecar,
                        source_sha256 == copied_sha256
                        and source_sha512 == copied_sha512,
                    ),
                )
            except InterruptedError:
                self.root.after(0, self._finish_hash_cancelled)
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, lambda e=exc: self._on_error(str(e)))
            finally:
                if temporary is not None:
                    try:
                        temporary.unlink(missing_ok=True)
                    except OSError as exc:
                        _LOG.warning("Could not remove interrupted workspace copy %s: %s", temporary, exc)

        threading.Thread(target=_worker, daemon=True).start()

    def _finish_workspace_copy(
        self,
        target: Path,
        sidecar: Path,
        matches: bool,
    ) -> None:
        self._cancel_event = None
        self._set_busy(False)
        result = "SHA-256 일치" if matches else "SHA-256 불일치"
        self.status_var.set(self._t("st_ws_done").format(name=target.name, result=result))
        messagebox.showinfo(
            "워크스페이스 복사 완료",
            f"Decepticon 워크스페이스로 복사했습니다:\n{target}\n\n"
            f"무결성 결과: {result}\n기록 파일: {sidecar}\n\n"
            f"CLI 입력 예시:\n/workspace/{target.name} 를 reverser와 REA(Ghidra)로 분석해줘",
        )

    def save_current_pc_baseline(self) -> None:
        if self._busy:
            return
        if isinstance(self._last_report, dict) and self._last_report.get("kind") == "local_pc_audit":
            out = save_pc_baseline(self._last_report)
            self.status_var.set(self._t("st_baseline_saved").format(name=out.name))
            messagebox.showinfo("기준선 저장", f"현재 PC 상태를 기준선으로 저장했습니다.\n{out}")
            return

        self._set_busy(True, cancellable=False)
        self.status_var.set(self._t("st_baseline_saving"))
        analysis_limit = self._effective_analysis_limit_bytes()

        def _worker() -> None:
            try:
                pc = inspect_local_pc(max_analysis_bytes=analysis_limit)
                out = save_pc_baseline(pc)
                self.root.after(0, lambda: self._on_baseline_saved(out))
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, lambda e=exc: self._on_error(str(e)))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_baseline_saved(self, out: Path) -> None:
        self._set_busy(False)
        self.status_var.set(self._t("st_baseline_saved").format(name=out.name))
        messagebox.showinfo("기준선 저장", f"현재 PC 상태를 기준선으로 저장했습니다.\n{out}")

    def toggle_folder_watch(self) -> None:
        if self._watch_active:
            self._watch_active = False
            self.btn_watch.set_text(self._t("btn_watch"))
            self.btn_watch.set_override_fill(None)
            self.watch_status_var.set("")
            self.status_var.set(self._t("st_watch_stopped"))
            _LOG.info("Folder watch stopped")
            return

        default_dl = Path.home() / "Downloads"
        chosen = filedialog.askdirectory(
            title="실시간 감시할 폴더 선택 (기본: Downloads)",
            initialdir=str(default_dl) if default_dl.is_dir() else str(Path.home()),
        )
        if not chosen:
            return
        watch_path = Path(chosen)
        watch_exts = {".exe", ".dll", ".pyd", ".vbs", ".ps1", ".bat", ".cmd", ".js"}
        self._watch_dir = watch_path
        self._watch_seen = {
            str(p)
            for p in watch_path.iterdir()
            if p.is_file() and p.suffix.lower() in watch_exts
        }
        self._watch_active = True
        self.btn_watch.set_text(self._t("btn_watch_stop"))
        self.btn_watch.set_override_fill(self.colors["success"])
        self.watch_status_var.set(self._t("watch_active").format(folder=watch_path.name))
        self.status_var.set(self._t("st_watching").format(path=watch_path))
        _LOG.info("Folder watch started: %s", watch_path)
        self.root.after(3000, self._poll_watch_dir)

    def _poll_watch_dir(self) -> None:
        if not self._watch_active or self._watch_dir is None:
            return
        watch_exts = {".exe", ".dll", ".pyd", ".vbs", ".ps1", ".bat", ".cmd", ".js"}
        try:
            current = [
                p
                for p in self._watch_dir.iterdir()
                if p.is_file() and p.suffix.lower() in watch_exts
            ]
        except OSError:
            current = []

        new_files = [p for p in current if str(p) not in self._watch_seen]
        if new_files and not self._busy:
            target = new_files[0]
            self._watch_seen.add(str(target))
            self._check_watched_target(target)

        if self._watch_active:
            self.root.after(3000, self._poll_watch_dir)

    def _check_watched_target(self, target: Path) -> None:
        cancel_event = threading.Event()
        self._cancel_event = cancel_event
        self._set_busy(True)
        self.status_var.set(self._t("st_watch_check").format(name=target.name))

        def _worker() -> None:
            try:
                hashes, _, _ = _hash_file_digests(target, cancel_event)
                sha256 = hashes["SHA-256"]
                trusted = is_trusted_hash(sha256)
                self.root.after(
                    0,
                    lambda: self._continue_watched_target(target, trusted),
                )
            except InterruptedError:
                self.root.after(0, self._finish_hash_cancelled)
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, lambda e=exc: self._watch_target_error(target, e))

        threading.Thread(target=_worker, daemon=True).start()

    def _watch_target_error(self, target: Path, error: Exception) -> None:
        self._on_error(f"감시 파일 검사 실패: {target}\n{error}\n파일을 수동으로 다시 검사해 주세요.")

    def _continue_watched_target(self, target: Path, trusted: bool) -> None:
        if self._cancel_event is not None and self._cancel_event.is_set():
            self._finish_hash_cancelled()
            return
        self._cancel_event = None
        self._set_busy(False)
        if trusted:
            self.status_var.set(self._t("st_watch_skip").format(name=target.name))
            return
        self.file_var.set(str(target))
        use_ai = bool(
            self._llm_ok
            and self.llm_url_var.get().strip()
            and self.model_var.get().strip()
        )
        self.start_analysis(use_llm=use_ai, source="folder_watch")

    def start_folder_audit(self, target_dir: Path | None = None) -> None:
        if self._busy:
            return
        if target_dir is None:
            folder = filedialog.askdirectory(title="배포 전 일괄 점검할 폴더 선택")
            if not folder:
                return
            root_dir = Path(folder)
        else:
            root_dir = Path(target_dir)
        self._set_busy(True)
        self.status_var.set(self._t("st_folder_auditing").format(path=root_dir))
        cancel_event = threading.Event()
        self._cancel_event = cancel_event
        llm_url = self.llm_url_var.get().strip()
        model = self.model_var.get().strip()
        lang = self.lang
        unlimited = bool(self.llm_unlimited_var.get())
        respect_gi = self.respect_gitignore_var.get()
        source_only = self.source_only_var.get()
        analysis_limit = self._effective_analysis_limit_bytes()

        def _worker() -> None:
            try:
                audit = audit_directory(
                    root_dir,
                    respect_gitignore=respect_gi,
                    source_only=source_only,
                    cancel_event=cancel_event,
                    max_analysis_bytes=analysis_limit,
                    max_files=None if unlimited else 1500,
                )
                self._record_folder_audit_history(audit)
                ai_summary = ""
                if llm_url:
                    self.root.after(
                        0,
                        lambda m=model: self.status_var.set(self._t("st_folder_llm").format(model=m)),
                    )
                    ai_summary = query_folder_audit_llm(
                        audit,
                        base_url=llm_url,
                        model=model,
                        timeout=self._llm_timeout_seconds,
                        lang=lang,
                        unlimited=unlimited,
                    )
                self.root.after(0, lambda: self._render_folder_audit(audit, ai_summary))
            except InterruptedError:
                self.root.after(0, self._finish_hash_cancelled)
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, lambda e=exc: self._on_error(str(e)))

        threading.Thread(target=_worker, daemon=True).start()

    def _render_folder_audit(self, audit: dict, ai_summary: str = "") -> None:
        self._last_report = audit
        self._last_ai_text = ai_summary

        app_items = audit.get("app_items") or [
            x for x in audit["items"] if not x.get("is_runtime")
        ]
        prod_app_items = [x for x in app_items if not x.get("is_test")]
        test_items = [x for x in app_items if x.get("is_test")]
        all_items = audit["items"]

        def _sort_key(x: dict) -> tuple:
            info_only = x["flags"] in (["참고_평문_PY"], ["참고_모델_메타"])
            return (
                x["flags"] in (["양호"], ["신뢰 예외"], ["참고_평문_PY"], ["참고_모델_메타"]),
                info_only,
                -x.get("secret_count", 0),
                -x.get("security_hint_count", 0),
                -x["risk_score"],
            )

        rel_chk = audit.get("release_checks") or {}
        release_line = ""
        if isinstance(rel_chk, dict) and rel_chk:
            lic_txt = "있음" if rel_chk.get("has_license") else "누락"
            dep_txt = "있음" if rel_chk.get("has_dependency_manifest") else "누락"
            release_line = f"배포 누락 체크: 라이선스({lic_txt}) · 의존성 명세({dep_txt})"

        info_cnt = audit.get("app_info_count", 0)
        info_txt = f" · 참고 {info_cnt}개" if info_cnt else ""
        test_cnt = audit.get("test_scanned_count", len(test_items))
        test_flag_cnt = audit.get("test_flagged_count", 0)
        test_txt = f" | 테스트 제외 {test_cnt}개(주의 {test_flag_cnt}개)" if test_cnt else ""
        lines: list[str] = [
            f"=== 배포 폴더 일괄 보안 점검: {audit['root']} ===",
            (
                f"순수 앱 파일: {len(prod_app_items)}개 (주의 {audit.get('app_flagged_count', 0)}개{info_txt} | "
                f"소스 {audit.get('source_scanned_count', len(prod_app_items))} / 바이너리 {audit.get('binary_scanned_count', 0)})"
                f"{test_txt} | 전체(런타임 포함): {audit['scanned_count']}개 (주의 {audit['flagged_count']}개)"
            ),
            *( [release_line] if release_line else [] ),
            "",
            "=== [1] 순수 앱 파일 점검 결과 (런타임·테스트 제외) ===",
            "-" * 96,
            f"{'상태/플래그':<40} {'엔트로피':>8} {'위험':>4} {'크기':>10}  파일",
            "-" * 96,
        ]
        for item in sorted(prod_app_items, key=_sort_key):
            flag_str = ", ".join(item["flags"])
            lines.append(
                f"{flag_str:<40} {item['entropy']:>8.3f} {item['risk_score']:>4} {item['size_bytes']:>10}  {item['rel_path']}"
            )

        if test_items:
            lines.extend(
                [
                    "",
                    f"=== [2] 테스트·검증 파일 요약 ({len(test_items)}개 — 기본 요약에서 분리됨, 주의 {test_flag_cnt}개) ===",
                ]
            )
            test_only_flagged = [
                it for it in sorted(test_items, key=_sort_key)
                if it["flags"] not in (["양호"], ["신뢰 예외"], ["참고_평문_PY"], ["참고_모델_메타"])
            ]
            if test_only_flagged:
                for item in test_only_flagged[:20]:
                    flag_str = ", ".join(item["flags"])
                    lines.append(
                        f"{flag_str:<40} {item['entropy']:>8.3f} {item['risk_score']:>4} {item['size_bytes']:>10}  {item['rel_path']}"
                    )
            else:
                preview = ", ".join(
                    f"{it['rel_path']} ({'/'.join(it['flags'])}, {it['size_bytes']} B)"
                    for it in sorted(test_items, key=_sort_key)[:10]
                )
                more = f" 외 {len(test_items) - 10}개" if len(test_items) > 10 else ""
                lines.append(f"  주의 항목 없음 — {preview}{more}")

        lines.extend(
            [
                "",
                f"=== [{'3' if test_items else '2'}] 전체 파일 점검 결과 (런타임 포함) ===",
                "-" * 96,
                f"{'상태/플래그':<40} {'엔트로피':>8} {'위험':>4} {'크기':>10}  파일",
                "-" * 96,
            ]
        )
        for item in sorted(all_items, key=_sort_key):
            flag_str = ", ".join(item["flags"])
            lines.append(
                f"{flag_str:<40} {item['entropy']:>8.3f} {item['risk_score']:>4} {item['size_bytes']:>10}  {item['rel_path']}"
            )

        if audit.get("incomplete"):
            lines.append("\n=== 검사 미완료 ===")
            if audit.get("truncated"):
                lines.append("검사 파일 수 제한에 도달했습니다.")
            for error in audit.get("errors", []):
                meta_parts = []
                if error.get("size_bytes") is not None:
                    meta_parts.append(f"{error['size_bytes']} B")
                if error.get("sha256"):
                    meta_parts.append(f"SHA-256: {error['sha256']}")
                meta_suffix = f" ({', '.join(meta_parts)})" if meta_parts else ""
                lines.append(f"미검사: {error['path']} — {error['error']}{meta_suffix}")

        self._last_folder_text = "\n".join(lines)
        self._set_lazy_text(
            self.txt_ai,
            self._compose_ai_tab_text(
                audit, None, ai_summary or "[LLM 미연결 — 폴더 점검 표만 생성되었습니다.]"
            ),
        )
        self._set_text(self.txt_folder, self._last_folder_text)
        self._set_lazy_generated(
            self.txt_json,
            lambda: json.dumps(audit, ensure_ascii=False, indent=2),
        )
        self.notebook.select(self.txt_folder.master)
        self.status_var.set(
            f"폴더 점검 {'미완료' if audit.get('incomplete') else '완료'}: "
            f"앱 {len(app_items)}개(주의 {audit.get('app_flagged_count', 0)}) / 전체 {audit['scanned_count']}개"
        )
        self._cancel_event = None
        self._set_busy(False)
        self.check_llm_health()

    def _record_folder_audit_history(self, audit: dict) -> None:
        files = {
            Path(item["rel_path"]).as_posix(): {
                "sha256": item["sha256"],
                "sha512": item["sha512"],
                "size_bytes": item["size_bytes"],
                "mtime_ns": item.get("mtime_ns"),
            }
            for item in audit.get("items", [])
            if item.get("rel_path") and item.get("sha256") and item.get("sha512")
        }
        try:
            record_hash_check({
                "operation": "folder_audit",
                "target_path": str(Path(audit["root"]).resolve()),
                "algorithm": " + ".join(
                    audit.get("hash_algorithms", ["SHA-256", "SHA-512"])
                ),
                "algorithms": audit.get("hash_algorithms", ["SHA-256", "SHA-512"]),
                "snapshot": None if audit.get("incomplete") else {
                    "target_type": "folder",
                    "root": str(Path(audit["root"]).resolve()),
                    "algorithms": audit.get("hash_algorithms", ["SHA-256", "SHA-512"]),
                    "scope": "folder_audit",
                    "respect_gitignore": audit.get("respect_gitignore", False),
                    "source_only": audit.get("source_only", False),
                    "files": files,
                },
                "file_results": {
                    Path(item["rel_path"]).as_posix(): item.get("flags", [])
                    for item in audit.get("items", [])
                    if item.get("rel_path")
                },
                "result": {
                    "scanned_count": audit.get("scanned_count", 0),
                    "flagged_count": audit.get("flagged_count", 0),
                    "incomplete": audit.get("incomplete", False),
                    "truncated": audit.get("truncated", False),
                    "errors": audit.get("errors", []),
                },
            })
        except OSError as exc:
            self.root.after(0, lambda e=exc: self._notify_hash_history_error(e))

    def compare_folder_baseline(self) -> None:
        if not isinstance(self._last_report, dict) or "items" not in self._last_report:
            messagebox.showinfo("안내", "먼저 '폴더 점검'을 실행해 주세요.")
            return
        selected = filedialog.askopenfilename(
            title="비교할 이전 폴더 점검 JSON 선택",
            filetypes=[("JSON 파일", "*.json"), ("모든 파일", "*.*")],
        )
        if not selected:
            return
        try:
            diff = diff_folder_audit(self._last_report, Path(selected))
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("비교 오류", f"기준 JSON을 읽지 못했습니다:\n{exc}")
            return

        diff_lines = [
            f"=== 이전 점검 JSON 비교 결과 (기준: {Path(selected).name}) ===",
            (
                f"신규 탐지: {len(diff['new_flagged'])}건 | "
                f"해결됨: {len(diff['resolved'])}건 | "
                f"변화: {len(diff['changed'])}건 | "
                f"유지(주의): {diff['unchanged_flagged_count']}건"
            ),
        ]
        if diff["new_flagged"]:
            diff_lines.append("\n[+ 신규 탐지]")
            for it in diff["new_flagged"]:
                diff_lines.append(f"  + {it['rel_path']} -> {', '.join(it['flags'])}")
        if diff["changed"]:
            diff_lines.append("\n[~ 위험도/플래그 변화]")
            for it in diff["changed"]:
                diff_lines.append(
                    f"  ~ {it['rel_path']} (위험 {it['prev_risk']}->{it['cur_risk']}) -> {', '.join(it['cur_flags'])}"
                )
        if diff["resolved"]:
            diff_lines.append("\n[- 해결/제거됨]")
            for it in diff["resolved"]:
                diff_lines.append(f"  - {it['rel_path']} ({it['reason']})")
        diff_lines.append("\n" + "=" * 72 + "\n")

        self._set_text(self.txt_folder, "\n".join(diff_lines) + self._last_folder_text)
        self.notebook.select(self.txt_folder.master)
        self.status_var.set(
            f"JSON 비교 완료: 신규 {len(diff['new_flagged'])} / 해결 {len(diff['resolved'])} / 변화 {len(diff['changed'])}"
        )

    def _show_hash_menu(self) -> None:
        t = self.colors
        menu = tk.Menu(
            self.root,
            tearoff=0,
            bg=t["panel"],
            fg=t["fg"],
            activebackground=t["accent"],
            activeforeground=t["accent_fg"],
            font=FONT_UI,
        )
        menu.add_command(label=self._t("hash_save_file"), command=self.save_file_hash_baseline)
        menu.add_command(label=self._t("hash_save_folder"), command=self.save_folder_hash_baseline)
        menu.add_separator()
        menu.add_command(label=self._t("hash_compare"), command=self.compare_hash_baseline)
        menu.add_command(
            label=self._t("hash_compare_fast"),
            command=lambda: self.compare_hash_baseline(fast=True),
        )
        menu.add_command(label=self._t("hash_check_external"), command=self.verify_external_hash)
        menu.add_separator()
        menu.add_command(label=self._t("hash_history"), command=self.show_hash_history)
        menu.tk_popup(
            self.btn_hash.winfo_rootx(),
            self.btn_hash.winfo_rooty() + self.btn_hash.winfo_height(),
        )

    def save_file_hash_baseline(self) -> None:
        selected = filedialog.askopenfilename(title="SHA-256/SHA-512 기준을 저장할 파일 선택")
        if selected:
            self._save_hash_baseline(Path(selected))

    def save_folder_hash_baseline(self) -> None:
        selected = filedialog.askdirectory(title="SHA-256/SHA-512 기준을 저장할 폴더 선택")
        if selected:
            self._save_hash_baseline(Path(selected))

    def _save_hash_baseline(self, target: Path) -> None:
        initial_name = f"sha256_sha512_baseline_{target.name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        selected = filedialog.asksaveasfilename(
            title="SHA-256/SHA-512 기준 파일 저장",
            initialdir=str(target.parent),
            initialfile=initial_name,
            defaultextension=".json",
            filetypes=[("JSON 파일", "*.json"), ("모든 파일", "*.*")],
        )
        if not selected:
            return
        output = Path(selected)
        resolved_output = output.resolve()
        resolved_target = target.resolve()
        if resolved_output == resolved_target or (
            target.is_dir() and resolved_target in resolved_output.parents
        ):
            messagebox.showerror(
                "저장 오류",
                "기준 JSON은 검사 대상 파일과 같거나 검사 대상 폴더 안에 저장할 수 없습니다.",
            )
            return

        self._set_busy(True)
        self.status_var.set(self._t("st_hash_creating").format(target=target))
        cancel_event = threading.Event()
        self._cancel_event = cancel_event
        respect_gitignore = bool(self.respect_gitignore_var.get()) if target.is_dir() else False
        source_only = bool(self.source_only_var.get()) if target.is_dir() else False

        def _worker() -> None:
            try:
                baseline = create_hash_baseline(
                    target,
                    cancel_event,
                    respect_gitignore=respect_gitignore,
                    source_only=source_only,
                )
                write_atomic_bytes(
                    output,
                    json.dumps(baseline, ensure_ascii=False, indent=2).encode("utf-8"),
                )
                record_hash_check({
                    "operation": "baseline_created",
                    "target_path": str(target.resolve()),
                    "baseline_path": str(output.resolve()),
                    "algorithm": " + ".join(baseline["algorithms"]),
                    "algorithms": baseline["algorithms"],
                    "scanned_count": baseline["scanned_count"],
                })
                self.root.after(0, lambda: self._render_hash_baseline(baseline, output))
            except InterruptedError:
                self.root.after(0, self._finish_hash_cancelled)
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, lambda e=exc: self._on_error(str(e)))

        threading.Thread(target=_worker, daemon=True).start()

    def _render_hash_baseline(self, baseline: dict, output: Path) -> None:
        report = {**baseline, "kind": "file_integrity_baseline"}
        algorithms = baseline.get("algorithms", ["SHA-256"])
        algorithm_text = " + ".join(algorithms)
        lines = [
            f"=== {algorithm_text} 기준 ===",
            f"대상: {baseline['root']}",
            f"종류: {'파일' if baseline['target_type'] == 'file' else '폴더'}",
            f"알고리즘: {algorithm_text}",
            f"검사 파일: {baseline['scanned_count']}개",
            f"기준 파일: {output}",
        ]
        filters = baseline.get("filters")
        if baseline["target_type"] == "folder" and filters is not None:
            lines.append(
                f"필터: .gitignore {'적용' if filters['respect_gitignore'] else '미적용'} / "
                f"소스·설정만 {'적용' if filters['source_only'] else '미적용'} "
                "(기준 저장 당시 규칙 사용)"
            )
        if baseline["target_type"] == "file":
            entry = baseline["files"]["."]
            lines.extend(
                [
                    f"크기: {entry['size_bytes']} bytes",
                    f"수정시각(ns): {entry.get('mtime_ns', '-')}",
                    f"SHA-256: {entry['sha256']}",
                ]
            )
            if entry.get("sha512"):
                lines.append(f"SHA-512: {entry['sha512']}")
        self._last_report = report
        self._last_ai_text = ""
        self._last_folder_text = "\n".join(lines)
        self._set_text(self.txt_folder, self._last_folder_text)
        self._set_text(self.txt_json, json.dumps(report, ensure_ascii=False, indent=2))
        self.notebook.select(self.txt_folder.master)
        self.status_var.set(
            f"{algorithm_text} 기준 표시: {baseline['scanned_count']}개 파일"
        )
        self._cancel_event = None
        self._set_busy(False)

    def compare_hash_baseline(self, *, fast: bool = False) -> None:
        if fast and not messagebox.askyesno(
            self._t("hash_fast_title"),
            self._t("hash_fast_warning"),
            parent=self.root,
        ):
            return
        baseline_path = filedialog.askopenfilename(
            title="기준 JSON 선택 (없으면 먼저 해시 기준 저장)",
            filetypes=[("JSON 파일", "*.json"), ("모든 파일", "*.*")],
        )
        if not baseline_path:
            return
        try:
            baseline = load_hash_baseline(Path(baseline_path))
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("기준 파일 오류", str(exc))
            return

        if baseline["target_type"] == "file":
            selected = filedialog.askopenfilename(title="비교할 현재 파일 선택")
        else:
            selected = filedialog.askdirectory(title="비교할 현재 폴더 선택")
        if not selected:
            return

        target = Path(selected)
        self._start_hash_baseline_comparison(
            target, Path(baseline_path), fast=fast
        )

    def _start_hash_baseline_comparison(
        self,
        target: Path,
        baseline_path: Path,
        recheck_of: str = "",
        *,
        fast: bool = False,
    ) -> None:
        if self._busy:
            return
        self._set_busy(True)
        kind = "빠른 비교" if fast else "전체 해시 비교"
        self.status_var.set(self._t("st_hash_comparing").format(kind=kind, target=target))
        cancel_event = threading.Event()
        self._cancel_event = cancel_event
        self._active_hash_comparison = cancel_event
        self.btn_clear.set_enabled(False)
        self.btn_save.set_enabled(False)
        self.btn_actions.set_enabled(False)
        operation_id = uuid.uuid4().hex

        def _worker() -> None:
            try:
                report = compare_hash_baseline(
                    target,
                    baseline_path,
                    cancel_event,
                    fast=fast,
                )
                if cancel_event.is_set():
                    raise InterruptedError("Hash comparison cancelled.")
                history_entry = {
                    "operation": "baseline_compare",
                    "operation_id": operation_id,
                    "target_path": str(target.resolve()),
                    "baseline_path": str(baseline_path.resolve()),
                    "algorithm": report["algorithm"],
                    "result": {
                        "modified": len(report["modified"]),
                        "added": len(report["added"]),
                        "removed": len(report["removed"]),
                        "unchanged": report["unchanged_count"],
                        "mode": "fast" if fast else "full",
                        "reused": report.get("reused_count", 0),
                    },
                }
                if recheck_of:
                    history_entry["recheck_of"] = recheck_of
                try:
                    record_hash_check(history_entry, cancel_event=cancel_event)
                except InterruptedError:
                    raise
                except (OSError, ValueError) as exc:
                    raise RuntimeError(
                        f"이력 저장 확인 실패 (작업 ID: {operation_id}). "
                        "재검사 전 이력에서 기록 여부를 확인하세요. "
                        f"원인: {exc}"
                    ) from exc
                self.root.after(
                    0,
                    lambda: self._finish_hash_baseline_comparison(
                        cancel_event, report=report
                    ),
                )
            except InterruptedError:
                self.root.after(
                    0,
                    lambda: self._finish_hash_baseline_comparison(
                        cancel_event, cancelled=True
                    ),
                )
            except (SystemExit, KeyboardInterrupt) as exc:
                error = RuntimeError(f"Hash comparison worker stopped: {exc}")
                self.root.after(
                    0,
                    lambda: self._finish_hash_baseline_comparison(
                        cancel_event, error=error
                    ),
                )
            except Exception as exc:  # noqa: BLE001
                self.root.after(
                    0,
                    lambda error=exc: self._finish_hash_baseline_comparison(
                        cancel_event, error=error
                    ),
                )

        try:
            threading.Thread(target=_worker, daemon=True).start()
        except (OSError, RuntimeError) as exc:
            self._finish_hash_baseline_comparison(cancel_event, error=exc)

    def _finish_hash_baseline_comparison(
        self,
        cancel_event: threading.Event,
        *,
        report: dict | None = None,
        error: Exception | None = None,
        cancelled: bool = False,
    ) -> None:
        if self._cancel_event is not cancel_event:
            return
        self._active_hash_comparison = None
        self.btn_clear.set_enabled(True)
        self.btn_save.set_enabled(True)
        self.btn_actions.set_enabled(True)
        if cancelled:
            self._finish_hash_cancelled()
        elif error is not None:
            self._on_error(str(error))
        elif report is not None:
            self._render_hash_comparison(report)
            if cancel_event.is_set():
                self.status_var.set(
                    "이력 저장 단계에서 중지 요청이 들어와 결과가 기록되었습니다."
                )
        else:
            self._on_error("해시 비교 결과가 없습니다.")
        if self._closing_after_hash:
            self.root.destroy()

    def _render_hash_comparison(self, report: dict) -> None:
        self._last_report = report
        self._last_ai_text = ""
        self._last_folder_text = format_comparison(report)
        self._set_text(self.txt_folder, self._last_folder_text)
        json_text = json.dumps(report, ensure_ascii=False, indent=2)
        self._set_text(self.txt_json, json_text)
        self.notebook.select(self.txt_folder.master)
        self.status_var.set(comparison_status(report))
        self._cancel_event = None
        self._set_busy(False)

    def _finish_hash_cancelled(self) -> None:
        self._cancel_event = None
        self._set_busy(False)
        self.status_var.set(self._t("hash_cancelled"))

    def verify_external_hash(self) -> None:
        selected = filedialog.askopenfilename(title="외부에서 받은 해시와 비교할 파일 선택")
        if not selected:
            return
        expected = simpledialog.askstring(
            "SHA-256 / SHA-512 확인",
            "파일과 함께 제공된 SHA-256 또는 SHA-512 값을 붙여넣으세요.\n"
            "길이(64/128자리)를 자동 판별하며 sha256sum 형식도 지원합니다.",
            parent=self.root,
        )
        if expected is None:
            return
        try:
            algorithm, expected_hash = normalize_hash(expected)
        except ValueError as exc:
            messagebox.showerror("잘못된 해시", str(exc))
            return

        target = Path(selected)
        self._start_external_hash_check(target, expected_hash, algorithm=algorithm)

    def _start_external_hash_check(
        self,
        target: Path,
        expected_hash: str,
        recheck_of: str = "",
        *,
        algorithm: str = "",
    ) -> None:
        detected_algorithm, normalized_hash = normalize_hash(expected_hash)
        if algorithm and algorithm != detected_algorithm:
            raise ValueError("Provided hash algorithm does not match the hash length.")
        expected_hash = normalized_hash
        algorithm = detected_algorithm
        self._set_busy(True)
        self.status_var.set(self._t("st_hash_ext").format(algo=algorithm, target=target))
        cancel_event = threading.Event()
        self._cancel_event = cancel_event

        def _worker() -> None:
            try:
                report = verify_external_hash(target, expected_hash, cancel_event)
                history_entry = {
                    "operation": "external_hash",
                    "target_path": str(target.resolve()),
                    "algorithm": report["algorithm"],
                    "algorithms": report["algorithms"],
                    "expected_hash": report["expected_hash"],
                    "current_hash": report["current_hash"],
                    "sha256": report["sha256"],
                    "sha512": report["sha512"],
                    "matches": report["matches"],
                }
                if recheck_of:
                    history_entry["recheck_of"] = recheck_of
                record_hash_check(history_entry)
                self.root.after(0, lambda: self._render_external_hash_result(report))
            except InterruptedError:
                self.root.after(0, self._finish_hash_cancelled)
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, lambda e=exc: self._on_error(str(e)))

        threading.Thread(target=_worker, daemon=True).start()

    def _render_external_hash_result(self, report: dict) -> None:
        state = (
            f"일치 — 파일이 제공된 {report['algorithm']}과 같습니다."
            if report["matches"]
            else f"불일치 — 파일 내용이 제공된 {report['algorithm']}과 다릅니다."
        )
        lines = [
            f"=== 외부 제공 {report['algorithm']} 확인 결과 ===",
            f"파일: {report['root']}",
            f"결과: {state}",
            f"제공된 {report['algorithm']}: {report['expected_hash']}",
            f"계산된 {report['algorithm']}: {report['current_hash']}",
            f"동시 생성 SHA-256: {report['sha256']}",
            f"동시 생성 SHA-512: {report['sha512']}",
        ]
        self._last_report = report
        self._last_ai_text = ""
        self._last_folder_text = "\n".join(lines)
        self._set_text(self.txt_folder, self._last_folder_text)
        self._set_text(self.txt_json, json.dumps(report, ensure_ascii=False, indent=2))
        self.notebook.select(self.txt_folder.master)
        self.status_var.set(
            f"외부 {report['algorithm']} 확인 완료: {'일치' if report['matches'] else '불일치'}"
        )
        self._cancel_event = None
        self._set_busy(False)

    def show_hash_history(self) -> None:
        try:
            history = load_hash_check_history()
        except ValueError as exc:
            messagebox.showerror("해시 이력 오류", str(exc))
            return
        if not history:
            messagebox.showinfo("해시 검사 이력", "저장된 해시 검사 이력이 없습니다.")
            return

        window = tk.Toplevel(self.root)
        window.title("해시 검사 이력 / 재검사")
        window.geometry("760x360")
        window.transient(self.root)
        window.configure(bg=self.colors["panel"])
        scrollbar = tk.Scrollbar(window)
        scrollbar.pack(side="right", fill="y", padx=(0, 10), pady=10)
        listbox = tk.Listbox(
            window,
            bg=self.colors["input"],
            fg=self.colors["fg"],
            selectbackground=self.colors["accent"],
            font=FONT_MONO,
            yscrollcommand=scrollbar.set,
        )
        listbox.pack(fill="both", expand=True, side="left", padx=(10, 0), pady=10)
        scrollbar.configure(command=listbox.yview)
        recent = list(reversed(history[-100:]))
        for item in recent:
            operation = item.get("operation", "unknown")
            target = item.get("target_path", "")
            recorded_at = item.get("recorded_at", "")
            if operation in {"external_sha256", "external_hash"}:
                operation_name = "외부 해시"
                result = "일치" if item.get("matches") else "불일치"
            elif operation == "baseline_compare":
                result_data = item.get("result") or {}
                is_fast = result_data.get("mode") == "fast"
                operation_name = "빠른 비교" if is_fast else "기준 비교"
                result = (
                    f"변경 {result_data.get('modified', '?')}, "
                    f"추가 {result_data.get('added', '?')}, "
                    f"삭제 {result_data.get('removed', '?')}"
                )
                if is_fast:
                    result += f", 미검증 {result_data.get('reused', 0)}"
                if item.get("operation_id"):
                    result += f", ID {item['operation_id']}"
            elif operation == "folder_audit":
                operation_name = "폴더 점검"
                result_data = item.get("result") or {}
                result = (
                    f"검사 {result_data.get('scanned_count', 0)}, "
                    f"주의 {result_data.get('flagged_count', 0)}"
                )
            elif operation == "pc_audit":
                operation_name = "PC 점검"
                result_data = item.get("result") or {}
                result = (
                    f"외부 포트 {result_data.get('exposed_ports_count', 0)}, "
                    f"해시 {result_data.get('downloads_hashed', 0)}"
                )
            elif operation in {"file_triage", "folder_watch", "startup_argument", "workspace_copy"}:
                operation_name = {
                    "file_triage": "파일 분석",
                    "folder_watch": "폴더 감시",
                    "startup_argument": "파일 분석",
                    "workspace_copy": "워크스페이스 복사",
                }[operation]
                result_data = item.get("result") or {}
                result = (
                    "복사 검증 일치"
                    if operation == "workspace_copy" and result_data.get("copy_matches_source")
                    else (
                        "복사 검증 불일치"
                        if operation == "workspace_copy"
                        else str(result_data.get("severity", "검사 완료"))
                    )
                )
            else:
                operation_name = "기준 생성"
                result = f"기준 저장 {item.get('scanned_count', 0)}개"
            listbox.insert("end", f"{recorded_at} | {operation_name} | {result} | {target}")
        if recent:
            listbox.selection_set(0)

        buttons = tk.Frame(window, bg=self.colors["panel"])
        buttons.pack(fill="x", padx=10, pady=(0, 10))
        recheck_button = RoundedButton(
            buttons,
            "선택 기록 재검사",
            lambda: self._recheck_hash_history_entry(
                window, listbox, recent
            ),
            accent=True,
            width=140,
            height=30,
            parent_bg=self.colors["panel"],
        )
        recheck_button.pack(side="right", padx=(6, 0))
        recheck_button.apply_theme(self.colors, self.colors["panel"])
        close_button = RoundedButton(
            buttons,
            "닫기",
            window.destroy,
            width=70,
            height=30,
            parent_bg=self.colors["panel"],
        )
        close_button.pack(side="right")
        close_button.apply_theme(self.colors, self.colors["panel"])
        window.grab_set()

    def _recheck_hash_history_entry(
        self,
        window: tk.Toplevel,
        listbox: tk.Listbox,
        history: list[dict],
    ) -> None:
        selection = listbox.curselection()
        if not selection:
            messagebox.showinfo("해시 검사 이력", "재검사할 기록을 선택하세요.", parent=window)
            return
        entry = history[selection[0]]
        operation = entry.get("operation")
        target_value = entry.get("target_path")
        if not isinstance(target_value, str) or not target_value.strip():
            messagebox.showerror("재검사 오류", "이 기록에 검사 대상 경로가 없습니다.", parent=window)
            return
        target = Path(target_value)
        recheck_of = entry.get("recorded_at", "")
        window.destroy()
        if operation in {"baseline_created", "baseline_compare"}:
            baseline_value = entry.get("baseline_path")
            if not isinstance(baseline_value, str) or not baseline_value.strip():
                messagebox.showerror("재검사 오류", "이 기록에 기준 파일 경로가 없습니다.")
                return
            baseline_path = Path(baseline_value)
            if not target.is_file() and not target.is_dir():
                messagebox.showerror("재검사 오류", f"검사 대상을 찾을 수 없습니다:\n{target}")
                return
            if not baseline_path.is_file():
                messagebox.showerror("재검사 오류", f"기준 파일을 찾을 수 없습니다:\n{baseline_path}")
                return
            self._start_hash_baseline_comparison(target, baseline_path, recheck_of)
        elif operation in {"external_sha256", "external_hash"}:
            expected = str(entry.get("expected_hash") or entry.get("expected_sha256") or "")
            if not target.is_file():
                messagebox.showerror("재검사 오류", f"검사할 파일을 찾을 수 없습니다:\n{target}")
                return
            try:
                self._start_external_hash_check(
                    target,
                    expected,
                    recheck_of,
                    algorithm=str(entry.get("algorithm", "")),
                )
            except ValueError as exc:
                messagebox.showerror("재검사 오류", str(exc))
        elif operation in {
            "file_triage",
            "folder_watch",
            "startup_argument",
            "folder_audit",
            "history_compare",
            "workspace_copy",
        }:
            snapshot = entry.get("snapshot")
            if not isinstance(snapshot, dict) or not isinstance(snapshot.get("files"), dict):
                messagebox.showerror("재검사 오류", "이 기록에 비교할 해시 스냅샷이 없습니다.")
                return
            if not target.is_file() and not target.is_dir():
                messagebox.showerror("재검사 오류", f"검사 대상을 찾을 수 없습니다:\n{target}")
                return
            self._start_hash_snapshot_comparison(target, snapshot, recheck_of)
        else:
            messagebox.showinfo(
                "재검사 안내",
                "PC 점검 기록은 'PC 기준선 저장' 기능으로 다음 PC 점검과 비교할 수 있습니다.",
            )

    def _start_hash_snapshot_comparison(
        self,
        target: Path,
        baseline_snapshot: dict,
        recheck_of: str,
    ) -> None:
        self._set_busy(True)
        self.status_var.set(self._t("st_hash_hist").format(target=target))
        cancel_event = threading.Event()
        self._cancel_event = cancel_event
        analysis_limit = self._effective_analysis_limit_bytes()

        def _worker() -> None:
            try:
                if baseline_snapshot.get("scope") == "folder_audit":
                    audit = audit_directory(
                        target,
                        respect_gitignore=bool(
                            baseline_snapshot.get("respect_gitignore", False)
                        ),
                        source_only=bool(baseline_snapshot.get("source_only", False)),
                        cancel_event=cancel_event,
                        max_analysis_bytes=analysis_limit,
                    )
                    if audit.get("incomplete"):
                        raise ValueError("폴더 점검이 미완료되어 이력과 비교할 수 없습니다.")
                    current_snapshot = {
                        "target_type": "folder",
                        "root": audit["root"],
                        "algorithms": audit.get("hash_algorithms", ["SHA-256", "SHA-512"]),
                        "scope": "folder_audit",
                        "respect_gitignore": audit["respect_gitignore"],
                        "source_only": audit["source_only"],
                        "files": {
                            item["rel_path"]: {
                                "sha256": item["sha256"],
                                "sha512": item["sha512"],
                                "size_bytes": item["size_bytes"],
                                "mtime_ns": item.get("mtime_ns"),
                            }
                            for item in audit.get("items", [])
                        },
                    }
                else:
                    current = create_hash_baseline(target, cancel_event)
                    current_snapshot = {
                        "target_type": current["target_type"],
                        "root": current["root"],
                        "algorithms": current["algorithms"],
                        "files": current["files"],
                    }
                report = compare_hash_snapshots(
                    current_snapshot,
                    baseline_snapshot,
                    baseline_file=f"history:{recheck_of}",
                )
                record_hash_check({
                    "operation": "history_compare",
                    "target_path": str(target.resolve()),
                    "algorithm": "SHA-256 + SHA-512",
                    "algorithms": ["SHA-256", "SHA-512"],
                    "snapshot": current_snapshot,
                    "result": {
                        "modified": len(report["modified"]),
                        "added": len(report["added"]),
                        "removed": len(report["removed"]),
                        "unchanged": report["unchanged_count"],
                    },
                    "recheck_of": recheck_of,
                })
                self.root.after(0, lambda: self._render_hash_comparison(report))
            except InterruptedError:
                self.root.after(0, self._finish_hash_cancelled)
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, lambda e=exc: self._on_error(str(e)))

        threading.Thread(target=_worker, daemon=True).start()

    def start_analysis(self, *, use_llm: bool, source: str = "file_triage") -> None:
        if self._busy:
            return
        enabled_tools = self._enabled_tools_list()
        if not enabled_tools:
            messagebox.showwarning(self._t("tool_title"), self._t("tool_none_selected"))
            return
        raw_path = self.file_var.get().strip().strip('"')
        if not raw_path:
            messagebox.showwarning("안내", "먼저 분석할 파일을 선택하세요.")
            return
        target = Path(raw_path)
        if not target.is_file():
            messagebox.showerror("오류", f"파일을 찾을 수 없습니다:\n{target}")
            return

        cancel_event = threading.Event()
        self._cancel_event = cancel_event
        self._set_busy(True)
        self.status_var.set(self._t("pipeline_ready"))
        llm_url = self.llm_url_var.get().strip()
        model = self.model_var.get().strip()
        lang = self.lang
        unlimited = bool(self.llm_unlimited_var.get())
        executable_paths = {
            name: variable.get().strip() for name, variable in self.tool_path_vars.items()
        }
        yara_rules_path = self.yara_rules_path_var.get().strip()
        self._apply_control_panel_settings(silent=True)
        analysis_limit = self._effective_analysis_limit_bytes()
        capa_timeout = self._capa_timeout_seconds
        tool_timeout = self._tool_timeout_seconds
        llm_timeout = self._llm_timeout_seconds
        self._persist_settings()

        def _progress(name: str, index: int, total: int) -> None:
            self.root.after(
                0,
                lambda n=name, i=index, count=total: self.status_var.set(
                    self._t("pipeline_running").format(
                        current=i, total=count, name=n.upper()
                    )
                ),
            )

        def _worker() -> None:
            try:
                analysis = run_selected_pipeline(
                    target,
                    enabled_tools,
                    executable_paths,
                    yara_rules_path,
                    progress_callback=_progress,
                    cancel_event=cancel_event,
                    max_analysis_bytes=analysis_limit,
                    capa_timeout_seconds=capa_timeout,
                    tool_timeout_seconds=tool_timeout,
                )
                report = analysis["report"]
                rea_data = analysis["rea"]
                report["rea"] = self._summarize_rea_for_llm(rea_data)
                ai_text = ""
                ai_notice_key: str | None = None
                if cancel_event.is_set():
                    ai_notice_key = "ai_stopped_notice"
                    ai_text = self._t(ai_notice_key)
                elif use_llm and llm_url and model:
                    self._safe_after(
                        lambda m=model: self.status_var.set(self._t("llm_requesting").format(model=m)),
                    )
                    streamed: list[str] = []
                    header = f"{build_actionable_guidance(report, rea_data, lang=lang)}\n\n{self._t('llm_summary_header')}\n"
                    self._safe_after(lambda: (self.notebook.select(self.txt_ai.master), self._set_text(self.txt_ai, header)))

                    def _on_chunk(piece: str) -> None:
                        streamed.append(piece)
                        if len(streamed) <= 3 or len(streamed) % 4 == 0:
                            snapshot = header + "".join(streamed)
                            self._safe_after(lambda s=snapshot: self._set_text(self.txt_ai, s))

                    ai_text = query_local_llm(
                        report,
                        base_url=llm_url,
                        model=model,
                        timeout=llm_timeout,
                        lang=lang,
                        unlimited=unlimited,
                        on_chunk=_on_chunk,
                    )
                elif use_llm and not model:
                    ai_notice_key = "ai_model_empty_notice"
                    ai_text = self._t(ai_notice_key)
                elif not use_llm:
                    ai_notice_key = "ai_static_only_notice"
                    ai_text = self._t(ai_notice_key)
                self.root.after(
                    0,
                    lambda: self._render_results(
                        report,
                        rea_data,
                        ai_text,
                        history_source=source,
                        ai_notice_key=ai_notice_key,
                    ),
                )
            except InterruptedError:
                self.root.after(0, self._finish_hash_cancelled)
            except Exception as exc:  # noqa: BLE001
                if source == "folder_watch":
                    self.root.after(0, lambda e=exc: self._watch_target_error(target, e))
                else:
                    msg = str(exc) or type(exc).__name__
                    _LOG.exception("Analysis worker failed on %s", target)
                    self.root.after(0, lambda m=msg: self._on_error(m))

        threading.Thread(target=_worker, daemon=True).start()

    def _summarize_rea_for_llm(self, rea_data: dict) -> dict:
        if not rea_data.get("available"):
            return {"available": False}
        checks = rea_data.get("checks", {})
        summary: dict = {"available": True, "version": rea_data.get("version")}
        if "inspect-binary-hardening" in checks:
            h = checks["inspect-binary-hardening"]
            summary["hardening"] = h.get("hardening") or h.get("mitigations") or h
        if "inspect-pe-certificates" in checks:
            c = checks["inspect-pe-certificates"]
            summary["certificates"] = {
                "signed": bool(c.get("certificates") or c.get("has_certificate_table")),
                "count": len(c.get("certificates") or []),
            }
        if "inspect-pe-imports" in checks:
            imp = checks["inspect-pe-imports"]
            summary["imphash"] = (imp.get("imphash") or {}).get("md5")
            summary["imported_dlls"] = [d.get("name") for d in (imp.get("imports") or [])]
        if "inspect-pe-load-config" in checks:
            lc = checks["inspect-pe-load-config"]
            summary["tls_callbacks"] = lc.get("tls_callbacks") or lc.get("callbacks") or []
        return summary

    def _render_summary_cards(self, report: dict) -> tuple[dict, bool]:
        overall = compute_overall_triage_summary(report)
        trusted = is_trusted_hash(str(report.get("sha256") or "")) or is_trusted_publisher(report)
        t = self.colors
        if overall["decepticon_ran"]:
            b = report.get("binary", {})
            p = report.get("packer", {})
            fmt = f"{b.get('format', '-')} / {b.get('architecture', '-')} ({b.get('bitness', '-')}bit)"
            packed_txt = self._t("packer_suspected") if p.get("likely_packed") else self._t("packer_normal")
            packer_name = p.get("packer") or self._t("packer_none")
            ent = p.get("entropy", "-")
            self.meta_labels["format"].configure(text=fmt, fg=t["fg"])
            self.meta_labels["packer"].configure(
                text=f"{packed_txt} ({packer_name}, {self._t('packer_entropy')} {ent})",
                fg=t["warn"] if p.get("likely_packed") else t["fg"],
            )
            risk_head = self._t("risk_score_fmt").format(score=overall["risk_score"])
        else:
            skipped_txt = self._t("status_skipped")
            self.meta_labels["format"].configure(text=skipped_txt, fg=t["muted"])
            self.meta_labels["packer"].configure(text=skipped_txt, fg=t["muted"])
            risk_head = skipped_txt

        trust_tag = f" {self._t('trust_tag')}" if trusted else ""
        risk_summary = (
            f"{risk_head} | YARA {overall['yara_matches']} · "
            f"CAPA {overall['capa_rules']} · FLOSS {overall['floss_obfuscated']}{trust_tag}"
        )
        if overall["batch_findings"]:
            risk_summary += f" · BAT {overall['batch_findings']}"
        status_key = f"analysis_status_{overall.get('analysis_status', 'not_inspected')}"
        risk_summary += f" [{self._t(status_key)}]"
        sev = overall["severity"]
        risk_color = (
            t["success"]
            if trusted
            else (t["danger"] if sev == "high" else (t["warn"] if sev in {"medium", "unknown"} else t["success"]))
        )
        self.meta_labels["risk"].configure(text=risk_summary, fg=risk_color)
        sha_val = report.get("sha256", "-")
        analyzed_at = (
            report.get("analyzed_at")
            or (report.get("pipeline") or {}).get("analyzed_at")
        )
        if analyzed_at:
            lbl_dt = "검사 일시" if self.lang == "ko" else "Analyzed"
            sha_val = f"{sha_val}  |  {lbl_dt}: {analyzed_at}"
        self.meta_labels["sha256"].configure(text=sha_val)
        return overall, trusted

    def _render_results(
        self,
        report: dict,
        rea_data: dict,
        ai_text: str,
        *,
        record_history: bool = True,
        history_source: str = "file_triage",
        ai_notice_key: str | None = None,
    ) -> None:
        self._cancel_event = None
        self._last_report = report
        self._last_ai_text = ai_text
        self._last_ai_notice_key = ai_notice_key
        self._last_rea_data = rea_data

        overall, trusted = self._render_summary_cards(report)
        sev = overall["severity"]
        _LOG.info("File analyzed: %s (severity=%s, trusted=%s)", report.get("file"), sev, trusted)
        for tool_name, tool_res in (report.get("tools") or {}).items():
            if isinstance(tool_res, dict) and tool_res.get("status") in {"timeout", "error", "not_configured"}:
                _LOG.warning(
                    "Tool issue [%s] on %s: status=%s, summary=%s",
                    tool_name,
                    report.get("file"),
                    tool_res.get("status"),
                    str(tool_res.get("summary") or "").splitlines()[0] if tool_res.get("summary") else "",
                )
        if ai_text and ai_text.startswith("[LLM "):
            _LOG.warning("LLM issue on %s: %s", report.get("file"), ai_text.splitlines()[0])

        if record_history:
            try:
                from local_triage import compute_report_diff, find_previous_report_for_file

                prev_report = find_previous_report_for_file(
                    str(report.get("file") or ""),
                    exclude_analyzed_at=str(report.get("analyzed_at") or ""),
                )
                if prev_report is not None:
                    report["previous_diff"] = compute_report_diff(report, prev_report)
            except Exception:
                pass
        self._set_lazy_generated(
            self.txt_ai,
            lambda: self._compose_ai_tab_text(report, rea_data, ai_text),
        )
        self._set_lazy_generated(
            self.txt_static,
            lambda: (
                self._format_static_detail(report)
                if (
                    overall["decepticon_ran"]
                    or "source_inspection" in report
                    or "batch_inspection" in report
                    or "model_inspection" in report
                )
                else "[Decepticon 정적 분석 건너뜀]"
            ),
        )
        self._set_lazy_generated(
            self.txt_rea,
            lambda: json.dumps(rea_data, ensure_ascii=False, indent=2),
        )
        tools = report.get("tools", {})
        for name in ("capa", "floss", "yara"):
            tool_result = tools.get(name)
            if tool_result is None:
                self._set_text(self.tool_result_texts[name], "")
                continue
            self._set_lazy_generated(
                self.tool_result_texts[name],
                lambda n=name, result=tool_result: (
                    format_extension_tool_display(n, result, lang=self.lang)
                ),
            )
        pipeline = report.get("pipeline", {})
        self._set_text(
            self.tool_result_texts["pipeline"],
            format_pipeline_display(pipeline, lang=self.lang),
        )
        self._set_lazy_generated(
            self.txt_json,
            lambda: json.dumps(report, ensure_ascii=False, indent=2),
        )

        stages = pipeline.get("stages", [])
        elapsed = pipeline.get("duration_seconds", 0.0)
        self.status_var.set(
            format_pipeline_status_line(
                stages,
                elapsed,
                cancelled=bool(pipeline.get("cancelled")),
                lang=self.lang,
            )
        )
        self.tool_results_notebook.select(self.tool_result_frames["pipeline"])
        self.notebook.select(self.tool_results_frame)
        if record_history:
            try:
                record_recent_history(report, ai_text)
            except OSError:
                pass
            try:
                history_entry = build_file_hash_history_entry(
                    report,
                    history_source,
                    {
                        "severity": sev,
                        "risk_score": overall.get("risk_score"),
                    },
                )
                if history_entry is not None:
                    record_hash_check(history_entry)
            except OSError as exc:
                self._notify_hash_history_error(exc)
        self._set_busy(False)
        self.check_llm_health()

    def _format_static_detail(self, report: dict) -> str:
        from local_triage import (
            build_developer_release_checklist,
            explain_triage_risk,
            format_batch_finding_details,
        )

        lines: list[str] = []
        analyzed_at = (
            report.get("analyzed_at")
            or (report.get("pipeline") or {}).get("analyzed_at")
        )
        if analyzed_at:
            dt_lbl = "검사 일시" if self.lang == "ko" else "Analyzed at"
            lines.append(f"{dt_lbl}: {analyzed_at}\n")
        lines.extend(
            [
                self._t("sec_file_hash"),
                f"SHA-256: {report.get('sha256', '-')}",
                f"SHA-512: {report.get('sha512', '-')}",
            ]
        )
        rea_data = getattr(self, "_last_rea_data", None)
        s = report.get("symbols", {})
        if "symbols" in report:
            risk_exp = explain_triage_risk(report, rea_data, lang=self.lang)
            lines.append("\n" + self._t("sec_risk_rationale").format(score=s.get("risk_score", 0)))
            for note in risk_exp["context_notes"]:
                lines.append(f"- {note}")
            lines.append(
                "\n"
                + build_developer_release_checklist(
                    report,
                    rea_data,
                    lang=self.lang,
                )["formatted_text"]
            )
        if "model_inspection" in report:
            mi = report["model_inspection"]
            lines.append("\n" + self._t("sec_model_inspect").format(fmt=mi.get("format", "-")))
            lines.append(self._t("detail_model_risk").format(level=mi.get("risk_level", "-"), safe=mi.get("safe_to_load")))
            for item in mi.get("findings") or []:
                lines.append(f"- {item}")
        if "source_inspection" in report:
            source = report["source_inspection"]
            lines.append("\n" + self._t("sec_py_inspect"))
            lines.append(self._t("detail_status").format(status=source.get("status", "-")))
            lines.append(self._t("detail_py_not_exec"))
            if source.get("error"):
                lines.append(self._t("detail_error").format(err=source["error"]))
            for item in source.get("findings") or []:
                lines.append(
                    f"- {item.get('category', '-')}: "
                    f"line {item.get('line', '-')}: {item.get('detail', '-')}"
                )
        if "batch_inspection" in report:
            batch = report["batch_inspection"]
            lines.append("\n" + self._t("sec_bat_inspect"))
            lines.append(self._t("detail_status").format(status=batch.get("status", "-")))
            lines.append(self._t("detail_bat_not_exec"))
            if batch.get("error"):
                lines.append(self._t("detail_error").format(err=batch["error"]))
            for item in batch.get("findings") or []:
                lines.append(
                    f"- {item.get('category', '-')}: "
                    f"line {item.get('line', '-')}: {item.get('detail', '-')}"
                )
                lines.extend(format_batch_finding_details(item))

        if "symbols" in report:
            lines.append("\n" + self._t("sec_api_detect"))
            for key in (
                "command_exec",
                "dynamic_code",
                "network",
                "crypto",
                "anti_debug",
                "dangerous_c",
            ):
                vals = s.get(key) or []
                if vals:
                    lines.append(f"- {key}: {', '.join(vals)}")
            if s.get("risk_score", 0) == 0:
                lines.append(self._t("detail_no_api"))

            lines.append("\n" + self._t("sec_strings"))
            interesting = report.get("interesting_strings", {})
            if not interesting:
                lines.append(self._t("detail_no_strings"))
            else:
                for cat, items in interesting.items():
                    lines.append(self._t("detail_count_fmt").format(cat=cat, count=len(items)))
                    for item in items:
                        lines.append(f"  {item}")

            hints = report.get("security_hints") or []
            if hints:
                lines.append("\n" + self._t("sec_sec_hints"))
                for h in hints:
                    lines.append(f"  {h}")

        if "script_preview" in report:
            lines.append("\n" + self._t("sec_script_preview"))
            lines.append(report["script_preview"])
        return "\n".join(lines)

    def _on_error(self, msg: str) -> None:
        display_msg = msg.strip() or "알 수 없는 오류가 발생했습니다."
        _LOG.error("GUI error: %s", display_msg)
        self._cancel_event = None
        self._set_busy(False)
        self.status_var.set(self._t("st_error").format(msg=display_msg))
        messagebox.showerror("분석 오류", display_msg)

    def _default_report_filename(self) -> str:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        report = self._last_report or {}
        if report.get("kind") in {
            "file_integrity_baseline",
            "file_integrity_comparison",
            "file_integrity_external_hash",
        }:
            root_name = Path(str(report.get("root") or "target")).name or "target"
            return f"sha256_integrity_{root_name}_{stamp}.json"
        if "items" in report:
            root_name = Path(str(report.get("root") or "folder")).name or "folder"
            return f"folder_audit_{root_name}_{stamp}.json"
        if report.get("kind") == "local_pc_audit":
            return f"pc_audit_{stamp}.json"
        stem = Path(str(report.get("file") or "target")).stem or "target"
        return f"triage_{stem}_{stamp}.json"

    def manage_web_export_license(self) -> None:
        ok, msg = is_web_export_licensed()
        if ok:
            messagebox.showinfo(self._t("lic_title"), self._t("lic_already").format(msg=msg), parent=self.root)
            return
        self._prompt_web_export_license()

    def _ensure_web_export_license(self) -> bool:
        ok, _ = is_web_export_licensed()
        if ok:
            return True
        return self._prompt_web_export_license()

    def _prompt_web_export_license(self) -> bool:
        t = self.colors
        dlg = tk.Toplevel(self.root)
        dlg.title(self._t("lic_title"))
        dlg.configure(bg=t["bg"])
        dlg.resizable(False, False)
        dlg.transient(self.root)
        dlg.grab_set()

        frame = tk.Frame(dlg, bg=t["bg"], padx=16, pady=14)
        frame.pack(fill="both", expand=True)

        lbl = tk.Label(
            frame,
            text=self._t("lic_desc"),
            bg=t["bg"],
            fg=t["fg"],
            font=FONT_UI,
            justify="left",
            wraplength=480,
        )
        lbl.pack(anchor="w", pady=(0, 10))

        serial_var = tk.StringVar(value="")
        ent = tk.Entry(
            frame,
            textvariable=serial_var,
            width=60,
            bg=t["input"],
            fg=t["fg"],
            insertbackground=t["fg"],
            relief="flat",
            font=FONT_MONO,
        )
        ent.pack(fill="x", ipady=5, pady=(0, 12))
        ent.focus_set()

        result = {"ok": False}

        def on_activate() -> None:
            raw = serial_var.get().strip()
            if not raw:
                messagebox.showwarning(self._t("lic_title"), self._t("lic_empty"), parent=dlg)
                return
            ok, msg = activate_web_export(raw)
            if not ok:
                messagebox.showerror(self._t("lic_title"), self._t("lic_fail").format(msg=msg), parent=dlg)
                return
            result["ok"] = True
            self.status_var.set(self._t("lic_ok"))
            messagebox.showinfo(self._t("lic_title"), self._t("lic_ok"), parent=dlg)
            dlg.destroy()

        btn_row = tk.Frame(frame, bg=t["bg"])
        btn_row.pack(fill="x")
        RoundedButton(
            btn_row, self._t("lic_cancel"), dlg.destroy, width=90, height=28, parent_bg=t["bg"]
        ).pack(side="right", padx=(6, 0))
        RoundedButton(
            btn_row, self._t("lic_activate"), on_activate, width=100, height=28, accent=True, parent_bg=t["bg"]
        ).pack(side="right")

        ent.bind("<Return>", lambda _e: on_activate())
        dlg.bind("<Escape>", lambda _e: dlg.destroy())
        self.root.wait_window(dlg)
        return result["ok"]

    def save_report(self) -> None:
        if not self._last_report:
            messagebox.showinfo("안내", "저장할 분석 결과가 없습니다.")
            return
        path = filedialog.asksaveasfilename(
            title="분석 결과 저장",
            initialfile=self._default_report_filename(),
            defaultextension=".json",
            filetypes=[
                ("JSON 파일", "*.json"),
                ("HTML 보고서", "*.html"),
                ("Markdown 보고서", "*.md"),
                ("텍스트 리포트", "*.txt"),
            ],
        )
        if not path:
            return
        out = Path(path)
        ext = out.suffix.lower()
        if ext == ".html" and not self._ensure_web_export_license():
            return
        try:
            if ext == ".html":
                written = export_html_bundle(
                    out,
                    self._last_report,
                    self._last_ai_text,
                    lang=self.lang,
                    always_split=True,
                )
                if len(written) > 1:
                    self.status_var.set(
                        self._t("st_saved_split").format(name=written[0].name, count=len(written) - 1)
                    )
                else:
                    self.status_var.set(self._t("st_saved").format(path=out))
                if messagebox.askyesno("HTML 저장 완료", f"웹 보고서를 저장했습니다.\n{written[0]}\n\n브라우저로 바로 열까요?"):
                    if os.name == "nt":
                        os.startfile(str(written[0]))  # type: ignore[attr-defined]
                return
            elif ext == ".md":
                md_bytes = render_markdown_report(
                    self._last_report, self._last_ai_text, lang=self.lang
                ).encode("utf-8")
                write_atomic_bytes(out, md_bytes)
            elif ext == ".txt":
                if self._last_report.get("kind") in {
                    "file_integrity_baseline",
                    "file_integrity_comparison",
                    "file_integrity_external_hash",
                }:
                    text = f"{self._get_tab_text(self.txt_folder)}\n"
                elif "items" in self._last_report:
                    guidance = build_actionable_guidance(
                        self._last_report, getattr(self, "_last_rea_data", None), lang=self.lang
                    )
                    text = (
                        f"{guidance}\n\n"
                        f"[AI 요약]\n{self._last_ai_text}\n\n"
                        f"{self._get_tab_text(self.txt_folder)}\n"
                    )
                elif self._last_report.get("kind") == "local_pc_audit":
                    guidance = build_actionable_guidance(
                        self._last_report, getattr(self, "_last_rea_data", None), lang=self.lang
                    )
                    text = (
                        f"{guidance}\n\n"
                        f"[AI 요약]\n{self._last_ai_text}\n\n"
                        f"{self._get_tab_text(self.txt_pc)}\n"
                    )
                else:
                    guidance = build_actionable_guidance(
                        self._last_report, getattr(self, "_last_rea_data", None), lang=self.lang
                    )
                    static_part = (
                        self._format_static_detail(self._last_report)
                        if (
                            "symbols" in self._last_report
                            or "source_inspection" in self._last_report
                            or "batch_inspection" in self._last_report
                            or "model_inspection" in self._last_report
                        )
                        else "[Decepticon 정적 분석 건너뜀]"
                    )
                    text = (
                        f"파일: {self._last_report.get('file')}\n"
                        f"SHA-256: {self._last_report.get('sha256')}\n\n"
                        f"{guidance}\n\n"
                        f"[AI 요약]\n{self._last_ai_text}\n\n"
                        f"[정적 상세]\n{static_part}\n\n"
                        "[REA 정밀 검사]\n"
                        f"{json.dumps(self._last_rea_data, ensure_ascii=False, indent=2)}\n"
                    )
                    if self._last_report.get("tools"):
                        text += "\n[도구별 결과]\n"
                        for t_name, t_res in self._last_report["tools"].items():
                            if isinstance(t_res, dict):
                                text += (
                                    format_extension_tool_display(
                                        t_name,
                                        t_res,
                                        lang=self.lang,
                                        raw_json_max_bytes=64 * 1024,
                                    )
                                    + "\n\n"
                                )
                    if self._last_report.get("pipeline"):
                        text += "\n\n[분석 파이프라인 실행 경과]\n"
                        text += json.dumps(self._last_report["pipeline"], ensure_ascii=False, indent=2)
                write_atomic_bytes(out, text.encode("utf-8"))
            else:
                if "app_items" in self._last_report and "items" in self._last_report:
                    stem = out.with_suffix("")
                    all_path = Path(f"{stem}_전체.json")
                    app_path = Path(f"{stem}_앱전용.json")
                    all_payload = {
                        "report": self._last_report,
                        "ai_summary": self._last_ai_text,
                    }
                    app_only_report = {
                        "root": self._last_report.get("root"),
                        "scanned_count": self._last_report.get("app_scanned_count"),
                        "flagged_count": self._last_report.get("app_flagged_count"),
                        "incomplete": self._last_report.get("incomplete", False),
                        "truncated": self._last_report.get("truncated", False),
                        "errors": self._last_report.get("errors", []),
                        "items": self._last_report.get("app_items", []),
                    }
                    app_payload = {
                        "report": app_only_report,
                        "ai_summary": self._last_ai_text,
                    }
                    write_atomic_bytes(
                        all_path,
                        json.dumps(all_payload, ensure_ascii=False, indent=2).encode("utf-8"),
                    )
                    write_atomic_bytes(
                        app_path,
                        json.dumps(app_payload, ensure_ascii=False, indent=2).encode("utf-8"),
                    )
                    self.status_var.set(self._t("st_saved_two").format(app=app_path.name, all=all_path.name))
                    return
                payload = {
                    "report": self._last_report,
                    "ai_summary": self._last_ai_text,
                }
                write_atomic_bytes(
                    out,
                    json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"),
                )
        except OSError as exc:
            _LOG.error("Save failed: %s", exc)
            messagebox.showerror("저장 오류", f"결과를 저장하지 못했습니다:\n{exc}")
            return
        self.status_var.set(self._t("st_saved").format(path=out))

    def _hash_comparison_active(self) -> bool:
        return (
            self._active_hash_comparison is not None
            and self._cancel_event is self._active_hash_comparison
        )

    def clear_results(self) -> None:
        if self._hash_comparison_active():
            messagebox.showinfo(
                "초기화 안내",
                "해시 비교가 끝나거나 중지된 후 초기화할 수 있습니다.",
            )
            return
        self._last_report = None
        self._last_ai_text = ""
        self._last_ai_notice_key = None
        self._last_rea_data = None
        self._last_folder_text = ""
        if hasattr(self, "btn_reanalyze_ai"):
            self.btn_reanalyze_ai.set_enabled(False)
        if hasattr(self, "_pending_tab_texts"):
            self._pending_tab_texts.clear()
        self._search_matches = []
        self._search_index = -1
        if hasattr(self, "search_count_var"):
            self.search_count_var.set("")
        for lbl in self.meta_labels.values():
            lbl.configure(text="-", fg=self.colors["fg"])
        self._set_text(self.txt_ai, "")
        self._set_text(self.txt_static, "")
        self._set_text(self.txt_rea, "")
        self._set_text(self.txt_folder, "")
        self._set_text(self.txt_pc, "")
        self._set_text(self.txt_json, "")
        for text_widget in self.tool_result_texts.values():
            self._set_text(text_widget, "")
        self.status_var.set(self._t("st_cleared"))


def _selftest() -> int:
    from web_export_license import is_web_export_licensed, license_paths

    _, _, pub_file = license_paths()
    if not pub_file.is_file():
        raise RuntimeError(f"Missing public key: {pub_file}")
    licensed, _ = is_web_export_licensed()
    if licensed:
        raise RuntimeError("Unexpected default license activation")

    root = tk.Tk()
    try:
        root.withdraw()
        app = TriageApp(root)
        app._apply_language("en", persist=False)
        root.update_idletasks()
    finally:
        root.destroy()
    print("SELFTEST OK")
    return 0


def main() -> int:
    if "--selftest" in sys.argv:
        try:
            return _selftest()
        except Exception:
            _LOG.exception("Selftest failed")
            return 1
    initial = sys.argv[1] if len(sys.argv) > 1 else ""
    root = tk.Tk()
    TriageApp(root, initial_file=initial)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
