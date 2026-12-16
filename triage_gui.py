"""Decepticon 보조 정적 분석 GUI (1024x768 호환, 순수 Python 3.12 + tkinter).

Docker 없이 Decepticon의 정적 리버싱 모듈(binary/packer/strings/symbols)과
로컬 LLM(Qwen4-35B-A3B @ llama-server)을 결합해 의심 파일을 트리아지합니다.
"""

from __future__ import annotations

from datetime import datetime
import json
import logging
import shutil
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from i18n import SUPPORTED_LANGUAGES, tr
from local_triage import (
    analyze_file,
    audit_directory,
    diff_folder_audit,
    diff_pc_baseline,
    fetch_llm_models,
    inspect_local_pc,
    query_folder_audit_llm,
    query_local_llm,
    query_pc_audit_llm,
    render_html_report,
    render_markdown_report,
    run_rea_inspection,
    save_pc_baseline,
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

MODEL_PRESETS = [
    "qwen3:8b",
    "llama3.1:8b",
    "Qwen4-35B-A3B",
    "Qwopus3.6-27B-Coder-MTP",
]


def _setup_logging() -> logging.Logger:
    log_dir = Path(__file__).resolve().parent / "logs"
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
    def __init__(self, root: tk.Tk, initial_file: str = "") -> None:
        self.root = root
        saved = load_settings()
        self.theme_name = saved.get("theme", "다크")
        if self.theme_name not in THEMES:
            self.theme_name = "다크"
        self.lang = saved.get("lang", "ko")
        self.colors = THEMES[self.theme_name]
        self._fullscreen = False
        self._pre_fs_geom = "1000x710"

        self.root.title(tr(self.lang, "title"))
        self.root.geometry("1000x710")
        self.root.minsize(880, 620)

        self.file_var = tk.StringVar(value=initial_file)
        self.llm_url_var = tk.StringVar(value="http://127.0.0.1:11434/v1")
        self.model_var = tk.StringVar(value=MODEL_PRESETS[0])
        self.respect_gitignore_var = tk.BooleanVar(value=True)
        self.source_only_var = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(value=tr(self.lang, "status_ready"))

        self._available_models: list[str] = list(MODEL_PRESETS)
        self._last_report: dict | None = None
        self._last_ai_text: str = ""
        self._last_folder_text: str = ""
        self._busy = False
        self._watch_active = False
        self._watch_dir: Path | None = None
        self._watch_seen: set[str] = set()
        self._llm_ok = False
        self._llm_count = 0
        self._active_nav = "file"
        self._nav_buttons: dict[str, RoundedButton] = {}
        self._sub_panels: dict[str, tk.Frame] = {}

        self._panel_widgets: list[tuple[tk.Widget, str]] = []
        self._text_widgets: list[tk.Text] = []
        self._tab_frames: list[tk.Frame] = []
        self._buttons_by_parent: list[tuple[RoundedButton, str]] = []
        self._labels_fg: list[tuple[tk.Label, str, str]] = []
        self._entries: list[tk.Entry] = []
        self._checks: list[tk.Checkbutton] = []

        self.root.bind("<F11>", lambda _e: self._toggle_fullscreen())
        self.root.bind("<Escape>", lambda _e: self._exit_fullscreen())

        self._build_ui()
        self._apply_theme(self.theme_name, persist=False)
        self._apply_language(self.lang, persist=False)
        _LOG.info("GUI started (theme=%s, lang=%s)", self.theme_name, self.lang)

        if initial_file and Path(initial_file).is_file():
            self.root.after(200, lambda: self.start_analysis(use_llm=True))
        else:
            self.root.after(200, self.check_llm_health)

    def _t(self, key: str) -> str:
        return tr(self.lang, key)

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
        # 1) 상단 통합 네비게이션 바 (타이틀 · 기능별 4탭 · 언어 · 테마 · 전체화면 · LLM 상태)
        header = tk.Frame(self.root, bg=t["panel"], padx=10, pady=6)
        header.pack(fill="x", side="top")
        self._panel_widgets.append((header, "panel"))

        self.lbl_header = tk.Label(header, text="", bg=t["panel"], fg=t["fg"], font=FONT_TITLE)
        self.lbl_header.pack(side="left", padx=(2, 10))
        self._labels_fg.append((self.lbl_header, "panel", "fg"))

        for key, width in (("file", 80), ("folder", 82), ("pc", 82), ("ai", 78)):
            nb = RoundedButton(
                header, "", lambda k=key: self._select_nav_tab(k), width=width, parent_bg=t["panel"]
            )
            nb.pack(side="left", padx=2)
            self._buttons_by_parent.append((nb, "panel"))
            self._nav_buttons[key] = nb

        self.llm_badge = tk.Label(
            header, text="", bg=t["btn"], fg=t["fg"], font=FONT_BOLD, padx=9, pady=4
        )
        self.llm_badge.pack(side="right", padx=(4, 0))

        self.btn_fs = RoundedButton(header, "", self._toggle_fullscreen, width=96, parent_bg=t["panel"])
        self.btn_fs.pack(side="right", padx=2)
        self._buttons_by_parent.append((self.btn_fs, "panel"))

        self.btn_theme = RoundedButton(header, "", self._show_theme_menu, width=102, parent_bg=t["panel"])
        self.btn_theme.pack(side="right", padx=2)
        self._buttons_by_parent.append((self.btn_theme, "panel"))

        self.btn_lang = RoundedButton(header, "", self._show_lang_menu, width=96, parent_bg=t["panel"])
        self.btn_lang.pack(side="right", padx=2)
        self._buttons_by_parent.append((self.btn_lang, "panel"))

        # 2) 기능별 1단 리본 패널 (선택된 탭의 컨트롤만 1줄로 표시 + 우측 공통 저장/초기화)
        cfg = tk.Frame(
            self.root, bg=t["card"], padx=10, pady=7, highlightbackground=t["border"], highlightthickness=1
        )
        cfg.pack(fill="x", padx=10, pady=(6, 6))
        self._panel_widgets.append((cfg, "card"))

        common_right = tk.Frame(cfg, bg=t["card"])
        common_right.pack(side="right", padx=(8, 0))
        self._panel_widgets.append((common_right, "card"))

        self.btn_clear = RoundedButton(common_right, "", self.clear_results, width=68, height=28, parent_bg=t["card"])
        self.btn_clear.pack(side="right", padx=(4, 0))
        self._buttons_by_parent.append((self.btn_clear, "card"))

        self.btn_save = RoundedButton(common_right, "", self.save_report, width=64, height=28, parent_bg=t["card"])
        self.btn_save.pack(side="right")
        self._buttons_by_parent.append((self.btn_save, "card"))

        # 2-1) 파일 분석 탭
        p_file = tk.Frame(cfg, bg=t["card"])
        self._panel_widgets.append((p_file, "card"))
        self._sub_panels["file"] = p_file

        self.lbl_target = tk.Label(p_file, text="", anchor="w", bg=t["card"], fg=t["muted"], font=FONT_BOLD)
        self.lbl_target.pack(side="left", padx=(0, 6))
        self._labels_fg.append((self.lbl_target, "card", "muted"))

        ent_file = tk.Entry(
            p_file, textvariable=self.file_var, bg=t["input"], fg=t["fg"],
            insertbackground=t["fg"], relief="flat", font=FONT_MONO,
        )
        ent_file.pack(side="left", fill="x", expand=True, ipady=4, padx=(0, 6))
        self._entries.append(ent_file)

        self.btn_browse = RoundedButton(p_file, "", self.browse_file, width=78, height=28, parent_bg=t["card"])
        self.btn_browse.pack(side="left", padx=2)
        self._buttons_by_parent.append((self.btn_browse, "card"))

        self.btn_static = RoundedButton(
            p_file, "", lambda: self.start_analysis(use_llm=False), width=86, height=28, parent_bg=t["card"]
        )
        self.btn_static.pack(side="left", padx=2)
        self._buttons_by_parent.append((self.btn_static, "card"))

        self.btn_ai = RoundedButton(
            p_file, "", lambda: self.start_analysis(use_llm=True), accent=True, width=106, height=28, parent_bg=t["card"]
        )
        self.btn_ai.pack(side="left", padx=2)
        self._buttons_by_parent.append((self.btn_ai, "card"))

        self.btn_ws_copy = RoundedButton(
            p_file, "", self.copy_to_decepticon_workspace, width=112, height=28, parent_bg=t["card"]
        )
        self.btn_ws_copy.pack(side="left", padx=2)
        self._buttons_by_parent.append((self.btn_ws_copy, "card"))

        # 2-2) 폴더 점검 탭
        p_folder = tk.Frame(cfg, bg=t["card"])
        self._panel_widgets.append((p_folder, "card"))
        self._sub_panels["folder"] = p_folder

        self.btn_folder = RoundedButton(
            p_folder, "", self.start_folder_audit, accent=True, width=96, height=28, parent_bg=t["card"]
        )
        self.btn_folder.pack(side="left", padx=(0, 6))
        self._buttons_by_parent.append((self.btn_folder, "card"))

        self.btn_diff_json = RoundedButton(
            p_folder, "", self.compare_folder_baseline, width=110, height=28, parent_bg=t["card"]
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

        # 2-3) PC · 감시 탭
        p_pc = tk.Frame(cfg, bg=t["card"])
        self._panel_widgets.append((p_pc, "card"))
        self._sub_panels["pc"] = p_pc

        self.btn_pc = RoundedButton(
            p_pc, "", self.start_pc_audit, accent=True, width=96, height=28, parent_bg=t["card"]
        )
        self.btn_pc.pack(side="left", padx=(0, 6))
        self._buttons_by_parent.append((self.btn_pc, "card"))

        self.btn_pc_base = RoundedButton(
            p_pc, "", self.save_current_pc_baseline, width=116, height=28, parent_bg=t["card"]
        )
        self.btn_pc_base.pack(side="left", padx=(0, 6))
        self._buttons_by_parent.append((self.btn_pc_base, "card"))

        self.btn_watch = RoundedButton(
            p_pc, "", self.toggle_folder_watch, width=96, height=28, parent_bg=t["card"]
        )
        self.btn_watch.pack(side="left")
        self._buttons_by_parent.append((self.btn_watch, "card"))

        # 2-4) 설정 · AI 탭
        p_ai = tk.Frame(cfg, bg=t["card"])
        self._panel_widgets.append((p_ai, "card"))
        self._sub_panels["ai"] = p_ai

        self.lbl_llm_url = tk.Label(p_ai, text="", anchor="w", bg=t["card"], fg=t["muted"], font=FONT_BOLD)
        self.lbl_llm_url.pack(side="left", padx=(0, 6))
        self._labels_fg.append((self.lbl_llm_url, "card", "muted"))

        ent_url = tk.Entry(
            p_ai, textvariable=self.llm_url_var, width=32, bg=t["input"], fg=t["fg"],
            insertbackground=t["fg"], relief="flat", font=FONT_MONO,
        )
        ent_url.pack(side="left", ipady=4, padx=(0, 12))
        self._entries.append(ent_url)

        self.lbl_model = tk.Label(p_ai, text="", anchor="w", bg=t["card"], fg=t["muted"], font=FONT_BOLD)
        self.lbl_model.pack(side="left", padx=(0, 6))
        self._labels_fg.append((self.lbl_model, "card", "muted"))

        self.btn_model = RoundedButton(
            p_ai, f"{self.model_var.get()} ▾", self._show_model_menu, width=196, height=28, parent_bg=t["card"]
        )
        self.btn_model.pack(side="left", padx=(0, 8))
        self._buttons_by_parent.append((self.btn_model, "card"))

        self.btn_ping = RoundedButton(p_ai, "", self.check_llm_health, width=88, height=28, parent_bg=t["card"])
        self.btn_ping.pack(side="left")
        self._buttons_by_parent.append((self.btn_ping, "card"))

        self._select_nav_tab("file")

        # 4) 요약 카드 (해시 / 포맷 / 엔트로피 / 위험 점수)
        summary = tk.Frame(
            self.root, bg=t["panel"], padx=12, pady=8, highlightbackground=t["border"], highlightthickness=1
        )
        summary.pack(fill="x", padx=10, pady=(0, 6))
        self._panel_widgets.append((summary, "panel"))

        self.meta_labels: dict[str, tk.Label] = {}
        self.card_title_labels: dict[str, tk.Label] = {}
        fields = [
            ("format", "card_fmt"),
            ("packer", "card_packer"),
            ("risk", "card_risk"),
            ("sha256", "card_sha"),
        ]
        for idx, (key, title_key) in enumerate(fields):
            box = tk.Frame(summary, bg=t["panel"])
            box.pack(side="left", fill="x", expand=(key == "sha256"), padx=(0 if idx == 0 else 14, 0))
            self._panel_widgets.append((box, "panel"))
            tlbl = tk.Label(box, text="", bg=t["panel"], fg=t["muted"], font=FONT_UI)
            tlbl.pack(anchor="w")
            self._labels_fg.append((tlbl, "panel", "muted"))
            self.card_title_labels[key] = tlbl
            lbl = tk.Label(box, text="-", bg=t["panel"], fg=t["fg"], font=FONT_BOLD)
            lbl.pack(anchor="w")
            self._labels_fg.append((lbl, "panel", "fg"))
            self.meta_labels[key] = lbl

        # 5) 결과 뷰 (6탭)
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=(0, 6))

        self.txt_ai = self._make_text_tab(self.notebook, "tab_ai", FONT_UI)
        self.txt_static = self._make_text_tab(self.notebook, "tab_static", FONT_MONO)
        self.txt_rea = self._make_text_tab(self.notebook, "tab_rea", FONT_MONO)
        self.txt_folder = self._make_text_tab(self.notebook, "tab_folder", FONT_MONO)
        self.txt_pc = self._make_text_tab(self.notebook, "tab_pc", FONT_MONO)
        self.txt_json = self._make_text_tab(self.notebook, "tab_json", FONT_MONO)

        # 6) 하단 상태바
        status_bar = tk.Frame(self.root, bg=t["panel"], padx=10, pady=5)
        status_bar.pack(fill="x", side="bottom")
        self._panel_widgets.append((status_bar, "panel"))
        lbl_status = tk.Label(
            status_bar, textvariable=self.status_var, bg=t["panel"], fg=t["muted"], font=FONT_UI, anchor="w"
        )
        lbl_status.pack(fill="x")
        self._labels_fg.append((lbl_status, "panel", "muted"))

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

    def _show_theme_menu(self) -> None:
        t = self.colors
        menu = tk.Menu(
            self.root, tearoff=0, bg=t["panel"], fg=t["fg"],
            activebackground=t["accent"], activeforeground=t["accent_fg"], font=FONT_UI,
        )
        for name in THEMES:
            menu.add_command(label=name, command=lambda n=name: self._apply_theme(n))
        menu.tk_popup(self.btn_theme.winfo_rootx(), self.btn_theme.winfo_rooty() + self.btn_theme.winfo_height())

    def _show_lang_menu(self) -> None:
        t = self.colors
        menu = tk.Menu(
            self.root, tearoff=0, bg=t["panel"], fg=t["fg"],
            activebackground=t["accent"], activeforeground=t["accent_fg"], font=FONT_UI,
        )
        for code, label in SUPPORTED_LANGUAGES:
            menu.add_command(label=label, command=lambda c=code: self._apply_language(c))
        menu.tk_popup(self.btn_lang.winfo_rootx(), self.btn_lang.winfo_rooty() + self.btn_lang.winfo_height())

    def _select_nav_tab(self, tab_key: str) -> None:
        self._active_nav = tab_key
        for k, panel in self._sub_panels.items():
            if k == tab_key:
                panel.pack(side="left", fill="x", expand=True)
            else:
                panel.pack_forget()
        t = self.colors
        for k, nb in self._nav_buttons.items():
            nb.set_override_fill(t["accent"] if k == tab_key else None)

    def _apply_theme(self, theme_name: str, *, persist: bool = True) -> None:
        self.theme_name = theme_name
        t = apply_ttk_theme(self.root, theme_name)
        self.colors = t
        for w, role in self._panel_widgets:
            w.configure(bg=t[role])
            if role in ("card", "panel") and str(w.cget("highlightthickness")) != "0":
                w.configure(highlightbackground=t["border"])
        for lbl, role, fg_key in self._labels_fg:
            lbl.configure(bg=t[role], fg=t[fg_key])
        for ent in self._entries:
            ent.configure(bg=t["input"], fg=t["fg"], insertbackground=t["fg"])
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
        for k, nb in self._nav_buttons.items():
            nb.set_override_fill(t["accent"] if k == self._active_nav else None)
        self.btn_theme.set_text(f"{self._t('theme_btn')}: {theme_name} ▾")
        self._update_llm_badge(self._llm_ok, count=self._llm_count)
        if persist:
            save_settings(self.theme_name, self.lang)

    def _apply_language(self, lang_code: str, *, persist: bool = True) -> None:
        self.lang = lang_code
        self.root.title(self._t("title"))
        self.lbl_header.configure(text=self._t("header_title"))
        for key, tkey in (("file", "nav_file"), ("folder", "nav_folder"), ("pc", "nav_pc"), ("ai", "nav_ai")):
            self._nav_buttons[key].set_text(self._t(tkey))
        self.btn_folder.set_text(self._t("btn_folder"))
        self.btn_pc.set_text(self._t("btn_pc"))
        self.btn_watch.set_text(self._t("btn_watch_stop") if self._watch_active else self._t("btn_watch"))
        self.btn_static.set_text(self._t("btn_static"))
        self.btn_ai.set_text(self._t("btn_ai"))
        self.btn_save.set_text(self._t("btn_save"))
        self.btn_clear.set_text(self._t("btn_clear"))
        self.btn_ping.set_text(self._t("btn_ping"))
        self.btn_fs.set_text(self._t("btn_fs"))
        self.btn_theme.set_text(f"{self._t('theme_btn')}: {self.theme_name} ▾")
        lang_label = dict(SUPPORTED_LANGUAGES).get(lang_code, lang_code)
        self.btn_lang.set_text(f"{lang_label} ▾")

        self.lbl_target.configure(text=self._t("lbl_target"))
        self.btn_browse.set_text(self._t("btn_browse"))
        self.lbl_llm_url.configure(text=self._t("lbl_llm_url"))
        self.lbl_model.configure(text=self._t("lbl_model"))
        self.btn_ws_copy.set_text(self._t("btn_ws_copy"))
        self.btn_pc_base.set_text(self._t("btn_pc_base"))
        self.chk_gi.configure(text=self._t("chk_gitignore"))
        self.chk_src.configure(text=self._t("chk_source_only"))
        self.btn_diff_json.set_text(self._t("btn_diff_json"))

        for key, tkey in (("format", "card_fmt"), ("packer", "card_packer"), ("risk", "card_risk"), ("sha256", "card_sha")):
            self.card_title_labels[key].configure(text=self._t(tkey))

        tab_keys = ("tab_ai", "tab_static", "tab_rea", "tab_folder", "tab_pc", "tab_json")
        for idx, tkey in enumerate(tab_keys):
            self.notebook.tab(idx, text=self._t(tkey))

        self._update_llm_badge(self._llm_ok, count=self._llm_count)
        if not self._last_report:
            self.status_var.set(self._t("status_ready"))
        if persist:
            save_settings(self.theme_name, self.lang)

    def _set_text(self, widget: tk.Text, content: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", content)
        widget.configure(state="disabled")

    def _show_model_menu(self) -> None:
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
        for name in self._available_models:
            menu.add_command(label=name, command=lambda n=name: self._select_model(n))
        x = self.btn_model.winfo_rootx()
        y = self.btn_model.winfo_rooty() + self.btn_model.winfo_height()
        menu.tk_popup(x, y)

    def _select_model(self, name: str) -> None:
        self.model_var.set(name)
        self.btn_model.set_text(f"{name} ▾")

    def browse_file(self) -> None:
        selected = filedialog.askopenfilename(
            title="분석할 파일 선택",
            filetypes=[
                ("실행/스크립트 파일", "*.exe *.dll *.sys *.ps1 *.bat *.cmd *.vbs *.js *.py"),
                ("모든 파일", "*.*"),
            ],
        )
        if selected:
            self.file_var.set(selected)
            self.status_var.set(f"선택됨: {selected}")

    def check_llm_health(self) -> None:
        url = self.llm_url_var.get().strip()

        def _worker() -> None:
            ok, models = fetch_llm_models(url, timeout=3)
            self.root.after(0, lambda: self._update_llm_badge(ok, models))

        threading.Thread(target=_worker, daemon=True).start()

    def _update_llm_badge(self, ok: bool, models: list[str] | None = None, *, count: int = 0) -> None:
        self._llm_ok = ok
        t = self.colors
        if ok:
            if models:
                merged = list(models)
                for m in MODEL_PRESETS:
                    if m not in merged:
                        merged.append(m)
                self._available_models = merged
                if self.model_var.get() not in models:
                    self._select_model(models[0])
                self._llm_count = len(models)
            elif count:
                self._llm_count = count
            suffix = f" ({self._llm_count})" if self._llm_count else ""
            self.llm_badge.configure(text=f"{self._t('llm_ok')}{suffix}", bg=t["success"], fg="#ffffff")
        else:
            self._llm_count = 0
            self.llm_badge.configure(text=self._t("llm_fail"), bg=t["warn"], fg="#ffffff")

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        self.btn_folder.set_enabled(not busy)
        self.btn_pc.set_enabled(not busy)
        self.btn_static.set_enabled(not busy)
        self.btn_ai.set_enabled(not busy)

    def start_pc_audit(self) -> None:
        if self._busy:
            return
        self._set_busy(True)
        self.status_var.set("내 PC 읽기 전용 보안 점검 중 (포트 / 시작프로그램 / Downloads)...")
        llm_url = self.llm_url_var.get().strip()
        model = self.model_var.get().strip()

        def _worker() -> None:
            try:
                pc_audit = inspect_local_pc()
                ai_summary = ""
                if llm_url:
                    self.root.after(
                        0,
                        lambda: self.status_var.set(f"내 PC 점검 완료 — LLM({model}) 분석 중..."),
                    )
                    ai_summary = query_pc_audit_llm(pc_audit, base_url=llm_url, model=model)
                self.root.after(0, lambda: self._render_pc_audit(pc_audit, ai_summary))
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, lambda e=exc: self._on_error(str(e)))

        threading.Thread(target=_worker, daemon=True).start()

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
            ai_summary or "[LLM 미연결 — 내 PC 점검 표만 생성되었습니다.]",
        )
        self._set_text(self.txt_pc, "\n".join(lines))
        self._set_text(self.txt_json, json.dumps(pc_audit, ensure_ascii=False, indent=2))
        self.notebook.select(4)
        self.status_var.set(
            f"내 PC 점검 완료: 외부 포트 {pc_audit['exposed_ports_count']}개, 시작항목 {len(pc_audit['startup_registry']) + len(pc_audit['startup_files'])}개"
        )
        self._set_busy(False)
        self.check_llm_health()

    def copy_to_decepticon_workspace(self) -> None:
        raw_path = self.file_var.get().strip().strip('"')
        if not raw_path:
            messagebox.showwarning("안내", "먼저 대상 파일을 선택하세요.")
            return
        src = Path(raw_path)
        if not src.is_file():
            messagebox.showerror("오류", f"파일을 찾을 수 없습니다:\n{src}")
            return
        ws = Path.home() / ".decepticon" / "workspace"
        ws.mkdir(parents=True, exist_ok=True)
        dst = ws / src.name
        shutil.copy2(src, dst)
        self.status_var.set(f"워크스페이스 복사 완료: {dst}")
        messagebox.showinfo(
            "워크스페이스 복사 완료",
            f"Decepticon 본체 CLI에서 바로 분석할 수 있도록 복사했습니다:\n{dst}\n\n"
            f"CLI 입력 예시:\n/workspace/{src.name} 를 reverser와 REA(Ghidra)로 분석해줘",
        )

    def save_current_pc_baseline(self) -> None:
        if self._busy:
            return
        if isinstance(self._last_report, dict) and self._last_report.get("kind") == "local_pc_audit":
            out = save_pc_baseline(self._last_report)
            self.status_var.set(f"PC 기준선 저장 완료: {out.name}")
            messagebox.showinfo("기준선 저장", f"현재 PC 상태를 기준선으로 저장했습니다.\n{out}")
            return

        self._set_busy(True)
        self.status_var.set("현재 PC 상태를 기준선으로 수집 중...")

        def _worker() -> None:
            try:
                pc = inspect_local_pc()
                out = save_pc_baseline(pc)
                self.root.after(0, lambda: self._on_baseline_saved(out))
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, lambda e=exc: self._on_error(str(e)))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_baseline_saved(self, out: Path) -> None:
        self._set_busy(False)
        self.status_var.set(f"PC 기준선 저장 완료: {out.name}")
        messagebox.showinfo("기준선 저장", f"현재 PC 상태를 기준선으로 저장했습니다.\n{out}")

    def toggle_folder_watch(self) -> None:
        if self._watch_active:
            self._watch_active = False
            self.btn_watch.set_text(self._t("btn_watch"))
            self.btn_watch.set_override_fill(None)
            self.status_var.set("폴더 감시가 중지되었습니다.")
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
        self.status_var.set(f"실시간 폴더 감시 중: {watch_path} (새 실행/스크립트 자동 스캔)")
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
        for p in new_files:
            self._watch_seen.add(str(p))

        if new_files and not self._busy:
            target = new_files[0]
            self.file_var.set(str(target))
            self.status_var.set(f"[폴더 감시] 새 파일 감지 -> 자동 분석: {target.name}")
            self.start_analysis(use_llm=True)

        if self._watch_active:
            self.root.after(3000, self._poll_watch_dir)

    def start_folder_audit(self) -> None:
        if self._busy:
            return
        folder = filedialog.askdirectory(title="배포 전 일괄 점검할 폴더 선택")
        if not folder:
            return
        root_dir = Path(folder)
        self._set_busy(True)
        self.status_var.set(f"폴더 일괄 점검 중: {root_dir} ...")
        llm_url = self.llm_url_var.get().strip()
        model = self.model_var.get().strip()
        respect_gi = self.respect_gitignore_var.get()
        source_only = self.source_only_var.get()

        def _worker() -> None:
            try:
                audit = audit_directory(
                    root_dir,
                    respect_gitignore=respect_gi,
                    source_only=source_only,
                )
                ai_summary = ""
                if llm_url:
                    self.root.after(
                        0,
                        lambda: self.status_var.set(f"폴더 점검 완료 — LLM({model}) 배포 총평 생성 중..."),
                    )
                    ai_summary = query_folder_audit_llm(audit, base_url=llm_url, model=model)
                self.root.after(0, lambda: self._render_folder_audit(audit, ai_summary))
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, lambda e=exc: self._on_error(str(e)))

        threading.Thread(target=_worker, daemon=True).start()

    def _render_folder_audit(self, audit: dict, ai_summary: str = "") -> None:
        self._last_report = audit
        self._last_ai_text = ai_summary

        app_items = audit.get("app_items") or [
            x for x in audit["items"] if not x.get("is_runtime")
        ]
        all_items = audit["items"]

        def _sort_key(x: dict) -> tuple:
            return (
                x["flags"] == ["양호"],
                -x.get("secret_count", 0),
                -x.get("security_hint_count", 0),
                -x["risk_score"],
            )

        lines: list[str] = [
            f"=== 배포 폴더 일괄 보안 점검: {audit['root']} ===",
            (
                f"순수 앱 파일: {len(app_items)}개 (주의 {audit.get('app_flagged_count', 0)}개 | "
                f"소스 {audit.get('source_scanned_count', len(app_items))} / 바이너리 {audit.get('binary_scanned_count', 0)}) | "
                f"전체(런타임 포함): {audit['scanned_count']}개 (주의 {audit['flagged_count']}개)"
            ),
            "",
            "=== [1] 순수 앱 파일 점검 결과 (런타임 제외) ===",
            "-" * 96,
            f"{'상태/플래그':<40} {'엔트로피':>8} {'위험':>4} {'크기':>10}  파일",
            "-" * 96,
        ]
        for item in sorted(app_items, key=_sort_key):
            flag_str = ", ".join(item["flags"])
            lines.append(
                f"{flag_str:<40} {item['entropy']:>8.3f} {item['risk_score']:>4} {item['size_bytes']:>10}  {item['rel_path']}"
            )

        lines.extend(
            [
                "",
                "=== [2] 전체 파일 점검 결과 (런타임 포함) ===",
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

        self._last_folder_text = "\n".join(lines)
        self._set_text(
            self.txt_ai,
            ai_summary or "[LLM 미연결 — 폴더 점검 표만 생성되었습니다.]",
        )
        self._set_text(self.txt_folder, self._last_folder_text)
        self._set_text(self.txt_json, json.dumps(audit, ensure_ascii=False, indent=2))
        self.notebook.select(3)
        self.status_var.set(
            f"폴더 점검 완료: 앱 {len(app_items)}개(주의 {audit.get('app_flagged_count', 0)}) / 전체 {audit['scanned_count']}개"
        )
        self._set_busy(False)
        self.check_llm_health()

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
        self.notebook.select(3)
        self.status_var.set(
            f"JSON 비교 완료: 신규 {len(diff['new_flagged'])} / 해결 {len(diff['resolved'])} / 변화 {len(diff['changed'])}"
        )

    def start_analysis(self, *, use_llm: bool) -> None:
        if self._busy:
            return
        raw_path = self.file_var.get().strip().strip('"')
        if not raw_path:
            messagebox.showwarning("안내", "먼저 분석할 파일을 선택하세요.")
            return
        target = Path(raw_path)
        if not target.is_file():
            messagebox.showerror("오류", f"파일을 찾을 수 없습니다:\n{target}")
            return

        self._set_busy(True)
        self.status_var.set(f"정적 분석 중: {target.name} ...")
        llm_url = self.llm_url_var.get().strip()
        model = self.model_var.get().strip()

        def _worker() -> None:
            try:
                report = analyze_file(target)
                self.root.after(
                    0,
                    lambda: self.status_var.set(f"REA v6.8.0 정밀 검사 중: {target.name} ..."),
                )
                rea_data = run_rea_inspection(target)
                report["rea"] = self._summarize_rea_for_llm(rea_data)
                ai_text = ""
                if use_llm and llm_url:
                    self.root.after(
                        0,
                        lambda: self.status_var.set(f"로컬 LLM({model}) 분석 요청 중..."),
                    )
                    ai_text = query_local_llm(report, base_url=llm_url, model=model)
                elif not use_llm:
                    ai_text = "[정적 + REA 분석만 실행됨 — AI 요약을 보려면 상단의 '정적 + REA + AI'를 누르세요.]"
                self.root.after(0, lambda: self._render_results(report, rea_data, ai_text))
            except Exception as exc:  # noqa: BLE001
                self.root.after(0, lambda e=exc: self._on_error(str(e)))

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

    def _render_results(self, report: dict, rea_data: dict, ai_text: str) -> None:
        self._last_report = report
        self._last_ai_text = ai_text

        b = report.get("binary", {})
        p = report.get("packer", {})
        s = report.get("symbols", {})

        fmt = f"{b.get('format', '-')} / {b.get('architecture', '-')} ({b.get('bitness', '-')}bit)"
        packed_txt = "패킹 의심" if p.get("likely_packed") else "정상 범위"
        packer_name = p.get("packer") or "없음"
        ent = p.get("entropy", "-")
        score = s.get("risk_score", 0)

        t = self.colors
        self.meta_labels["format"].configure(text=fmt, fg=t["fg"])
        self.meta_labels["packer"].configure(
            text=f"{packed_txt} ({packer_name}, 엔트로피 {ent})",
            fg=t["warn"] if p.get("likely_packed") else t["fg"],
        )
        risk_color = t["danger"] if score >= 15 else (t["warn"] if score >= 5 else t["success"])
        self.meta_labels["risk"].configure(text=f"{score} 점", fg=risk_color)
        self.meta_labels["sha256"].configure(text=report.get("sha256", "-"))
        _LOG.info("File analyzed: %s (risk=%s)", report.get("file"), score)

        self._set_text(self.txt_ai, ai_text)
        self._set_text(self.txt_static, self._format_static_detail(report))
        self._set_text(self.txt_rea, json.dumps(rea_data, ensure_ascii=False, indent=2))
        self._set_text(self.txt_json, json.dumps(report, ensure_ascii=False, indent=2))

        self.status_var.set(f"분석 완료: {report.get('file')}")
        self._set_busy(False)
        self.check_llm_health()

    def _format_static_detail(self, report: dict) -> str:
        lines: list[str] = []
        s = report.get("symbols", {})
        lines.append("=== 위험 API / 심볼 탐지 ===")
        for key in ("command_exec", "dynamic_code", "network", "crypto", "anti_debug", "dangerous_c"):
            vals = s.get(key) or []
            if vals:
                lines.append(f"- {key}: {', '.join(vals)}")
        if s.get("risk_score", 0) == 0:
            lines.append("- 탐지된 위험 API 없음")

        lines.append("\n=== 추출된 주요 문자열 ===")
        interesting = report.get("interesting_strings", {})
        if not interesting:
            lines.append("- 특이 문자열(URL/IP/시크릿 등) 없음")
        else:
            for cat, items in interesting.items():
                lines.append(f"[{cat}] ({len(items)}건)")
                for item in items:
                    lines.append(f"  {item}")

        hints = report.get("security_hints") or []
        if hints:
            lines.append("\n=== 보안·라이선스 키워드 평문 노출 ===")
            for h in hints:
                lines.append(f"  {h}")

        if "script_preview" in report:
            lines.append("\n=== 스크립트 미리보기 ===")
            lines.append(report["script_preview"])
        return "\n".join(lines)

    def _on_error(self, msg: str) -> None:
        _LOG.error("GUI error: %s", msg)
        self._set_busy(False)
        self.status_var.set(f"오류 발생: {msg}")
        messagebox.showerror("분석 오류", msg)

    def save_report(self) -> None:
        if not self._last_report:
            messagebox.showinfo("안내", "저장할 분석 결과가 없습니다.")
            return
        path = filedialog.asksaveasfilename(
            title="분석 결과 저장",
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
        if ext == ".html":
            out.write_text(render_html_report(self._last_report, self._last_ai_text), encoding="utf-8")
        elif ext == ".md":
            out.write_text(render_markdown_report(self._last_report, self._last_ai_text), encoding="utf-8")
        elif ext == ".txt":
            text = (
                f"파일: {self._last_report.get('file')}\n"
                f"SHA-256: {self._last_report.get('sha256')}\n\n"
                f"[AI 요약]\n{self._last_ai_text}\n\n"
                f"[정적 상세]\n{self._format_static_detail(self._last_report)}\n"
            )
            out.write_text(text, encoding="utf-8")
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
                    "items": self._last_report.get("app_items", []),
                }
                app_payload = {
                    "report": app_only_report,
                    "ai_summary": self._last_ai_text,
                }
                all_path.write_text(
                    json.dumps(all_payload, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
                app_path.write_text(
                    json.dumps(app_payload, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
                self.status_var.set(f"2개 파일 저장 완료: {app_path.name} / {all_path.name}")
                return
            payload = {
                "report": self._last_report,
                "ai_summary": self._last_ai_text,
            }
            out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        self.status_var.set(f"저장 완료: {out}")

    def clear_results(self) -> None:
        self._last_report = None
        self._last_ai_text = ""
        self._last_folder_text = ""
        for lbl in self.meta_labels.values():
            lbl.configure(text="-", fg=self.colors["fg"])
        self._set_text(self.txt_ai, "")
        self._set_text(self.txt_static, "")
        self._set_text(self.txt_rea, "")
        self._set_text(self.txt_folder, "")
        self._set_text(self.txt_pc, "")
        self._set_text(self.txt_json, "")
        self.status_var.set("초기화되었습니다.")


def main() -> int:
    initial = sys.argv[1] if len(sys.argv) > 1 else ""
    root = tk.Tk()
    TriageApp(root, initial_file=initial)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
