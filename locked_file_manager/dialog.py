"""Tkinter dialog for Locked File Management (2-tier layout, 1024x768 safe)."""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Any, Callable

from locked_file_manager.actions import (
    delete_file_safely,
    quarantine_file,
    schedule_delete_on_reboot,
)
from locked_file_manager.diagnose import diagnose_locked_file
from locked_file_manager.dialog_actions import (
    copy_sha_to_clipboard,
    export_dialog_report,
    open_vt_lookup,
    run_ai_summary_async,
    run_confirmed_file_op,
    run_find_dups_async,
    run_trace_async,
)
from locked_file_manager.dialog_i18n import tr_lf
from locked_file_manager.formatters import (
    format_diag_text,
    format_history_text,
    format_vault_list_text,
)
from locked_file_manager.vault import list_vault_items
from locked_file_manager.vault_ui import (
    confirm_and_purge,
    confirm_and_purge_expired,
    confirm_and_restore,
)
from locked_file_manager.history import load_locked_file_history


def build_locked_file_panel(
    container: tk.Misc,
    *,
    dialog_parent: tk.Misc | None = None,
    ribbon_parent: tk.Misc | None = None,
    vault_ribbon_parent: tk.Misc | None = None,
    initial_file: Path | None = None,
    colors: dict[str, str],
    app_dir: Path,
    btn_cls: Any,
    font_ui: tuple[str, int],
    font_mono: tuple[str, int],
    llm_url: str = "",
    llm_model: str = "",
    lang: str = "ko",
    triage_report: dict[str, Any] | None = None,
    on_open_pc_audit: Callable[[], None] | None = None,
    close_on_pc_audit: bool = False,
) -> tk.Misc:
    """Build the Locked File Manager 2-tier UI inside any Frame or Toplevel."""
    owner = dialog_parent or container
    cur_lang = [lang]
    cur_colors = [dict(colors)]
    cur_llm = [llm_url, llm_model, triage_report]
    t_lf = lambda k: tr_lf(cur_lang[0], k)

    path_var = tk.StringVar(value=str(initial_file) if initial_file else "")
    readonly_var = tk.BooleanVar(value=False)
    last_diag: dict[str, Any] = {}
    is_ribbon = ribbon_parent is not None
    tb_bg = colors["card"] if is_ribbon else colors["panel"]
    entry_bg = colors["input"] if is_ribbon else colors["card"]

    # 1단/리본 툴바
    if is_ribbon:
        top = ribbon_parent
        row1 = tk.Frame(top, bg=tb_bg)
        row1.pack(fill="x", expand=True)
        row2 = row1
    else:
        top = tk.Frame(container, bg=tb_bg, padx=10, pady=8)
        top.pack(fill="x", padx=10, pady=(10, 6))
        row1 = tk.Frame(top, bg=tb_bg)
        row1.pack(fill="x")
        row2 = tk.Frame(top, bg=tb_bg)
        row2.pack(fill="x", pady=(8, 0))

    lbl_target = tk.Label(
        row1, text=t_lf("target"), bg=tb_bg,
        fg=colors["muted"] if is_ribbon else colors["fg"], font=font_ui,
    )
    lbl_target.pack(side="left", padx=(0, 4))
    ent = tk.Entry(
        row1,
        textvariable=path_var,
        width=14 if is_ribbon else 32,
        bg=entry_bg,
        fg=colors["fg"],
        insertbackground=colors["fg"],
        relief="flat" if is_ribbon else "sunken",
        font=font_ui,
    )
    ent.pack(side="left", fill="x", expand=True, ipady=4 if is_ribbon else 0, padx=(0, 4 if is_ribbon else 6))

    def _browse() -> None:
        sel = filedialog.askopenfilename(parent=owner, title="잠긴 파일 선택")
        if sel:
            path_var.set(sel)
            _run_diagnose()

    btn_browse = btn_cls(
        row1,
        t_lf("browse"),
        _browse,
        icon="📂" if is_ribbon else "",
        width=62 if is_ribbon else 82,
        height=48 if is_ribbon else 28,
        parent_bg=tb_bg,
    )
    btn_browse.pack(side="left", padx=(0, 3 if is_ribbon else 0))

    # 2단: 본문 결과 영역
    body = tk.Frame(container, bg=colors["bg"])
    body.pack(fill="both", expand=True, padx=0 if is_ribbon else 10, pady=(0, 0 if is_ribbon else 10))
    txt = tk.Text(
        body,
        bg=colors["input"] if is_ribbon else colors["card"],
        fg=colors["fg"],
        font=font_mono,
        wrap="word",
        relief="flat",
        padx=10,
        pady=8,
    )
    scroll = tk.Scrollbar(body, command=txt.yview)
    txt.configure(yscrollcommand=scroll.set)
    scroll.pack(side="right", fill="y")
    txt.pack(side="left", fill="both", expand=True)

    def _set_output(content: str) -> None:
        txt.configure(state="normal")
        txt.delete("1.0", "end")
        txt.insert("1.0", content)
        txt.configure(state="disabled")

    def _current_target() -> Path | None:
        raw = path_var.get().strip()
        if not raw:
            messagebox.showwarning("안내", "먼저 대상 파일을 선택하세요.", parent=owner)
            return None
        return Path(raw)

    def _run_diagnose() -> dict[str, Any] | None:
        target = _current_target()
        if target is None:
            return None
        diag = diagnose_locked_file(target, app_dir=app_dir)
        last_diag.clear()
        last_diag.update(diag)
        _set_output(format_diag_text(diag))
        return diag

    def _do_quarantine() -> None:
        run_confirmed_file_op(
            owner, _run_diagnose(), "안전 격리 확인", "안전 격리 (백업 이동)",
            lambda p: quarantine_file(p, _vault_dir(), app_dir=app_dir),
            {"quarantined", "partial_quarantine"}, "quarantine",
            "격리 결과", lambda: _run_diagnose(),
        )

    def _do_delete() -> None:
        run_confirmed_file_op(
            owner, _run_diagnose(), "일반 삭제 확인", "일반 삭제 (재시도 포함)",
            lambda p: delete_file_safely(
                p, clear_readonly=readonly_var.get(), app_dir=app_dir
            ),
            {"deleted"}, "deleted", "삭제 결과", lambda: _run_diagnose(),
        )

    def _do_reboot() -> None:
        run_confirmed_file_op(
            owner, _run_diagnose(), "재부팅 삭제 예약 확인",
            "다음 Windows 재부팅 시 삭제 예약",
            lambda p: schedule_delete_on_reboot(p, app_dir=app_dir),
            {"scheduled_reboot"}, "reboot_delete", "예약 결과",
        )

    def _do_trace_resurrection() -> None:
        target = _current_target()
        if target is None:
            return
        sha = str(last_diag.get("sha256") or "")
        run_trace_async(owner, target, sha, _set_output)

    def _do_find_dups() -> None:
        diag = last_diag if last_diag.get("sha256") else _run_diagnose()
        sha = str((diag or {}).get("sha256") or "")
        if not sha:
            messagebox.showwarning(
                "안내", "SHA-256 해시를 계산할 수 있어야 검색 가능합니다.", parent=owner
            )
            return
        sel = filedialog.askdirectory(parent=owner, title="사본 검색 폴더 선택")
        if not sel:
            return
        run_find_dups_async(owner, sha, Path(sel), _set_output)

    def _resolve_diag(target: Path) -> dict[str, Any]:
        if last_diag.get("path") == str(target):
            return last_diag
        return diagnose_locked_file(target, app_dir=app_dir)

    def _do_ai_summary() -> None:
        target = _current_target()
        if target is not None:
            run_ai_summary_async(
                owner, target, _resolve_diag(target), cur_llm[0], cur_llm[1],
                cur_lang[0], _set_output, triage_report=cur_llm[2],
            )

    def _show_history() -> None:
        _set_output(format_history_text(load_locked_file_history()))
    def _vault_dir() -> Path:
        return app_dir / "quarantine"
    def _show_vault() -> None:
        _set_output(format_vault_list_text(list_vault_items(_vault_dir())))
    def _do_restore() -> None:
        if confirm_and_restore(owner, _vault_dir(), cur_colors[0], btn_cls, font_mono):
            _show_vault()
    def _do_purge_vault() -> None:
        if confirm_and_purge(owner, _vault_dir(), cur_colors[0], btn_cls, font_mono):
            _show_vault()
    def _do_purge_expired() -> None:
        if confirm_and_purge_expired(owner, _vault_dir()):
            _show_vault()

    def _get_active_sha256() -> str:
        sha = str(last_diag.get("sha256") or "").strip()
        if not sha and path_var.get().strip():
            sha = str((_run_diagnose() or {}).get("sha256") or "").strip()
        if not sha:
            messagebox.showwarning(
                "안내", "먼저 파일을 선택해 SHA-256을 계산하세요.", parent=owner
            )
        return sha

    def _do_copy_sha() -> None:
        sha = _get_active_sha256()
        if sha:
            copy_sha_to_clipboard(owner, sha)
    def _do_vt() -> None:
        sha = _get_active_sha256()
        if sha:
            open_vt_lookup(sha)
    def _do_export_report() -> None:
        target = _current_target()
        if target is not None:
            export_dialog_report(owner, target, _resolve_diag(target))

    btn_map: dict[str, Any] = {"browse": btn_browse}
    extra_frames: list[tk.Frame] = []
    if is_ribbon:
        for k, icon_ch, w, cmd in (
            ("diag", "🔍", 66, _run_diagnose),
            ("quar", "🛡", 66, _do_quarantine),
            ("delete", "🗑", 66, _do_delete),
            ("reboot", "🔄", 74, _do_reboot),
            ("ai", "🤖", 74, _do_ai_summary),
        ):
            b = btn_cls(
                row1, t_lf(k), cmd, icon=icon_ch, accent=(k == "diag"),
                width=w, height=48, parent_bg=tb_bg,
            )
            b.pack(side="left", padx=(0, 3))
            btn_map[k] = b

        chk_ro = tk.Checkbutton(
            row1, text=t_lf("ro"), variable=readonly_var,
            bg=tb_bg, fg=colors["fg"], selectcolor=entry_bg,
            activebackground=tb_bg, font=font_ui,
        )
        chk_ro.pack(side="left", padx=(2, 0))

        if vault_ribbon_parent is not None:
            v_row = tk.Frame(vault_ribbon_parent, bg=tb_bg)
            v_row.pack(fill="x", expand=True)
            extra_frames.append(v_row)
            for k, icon_ch, w, cmd in (
                ("vault", "📦", 78, _show_vault),
                ("restore", "↩", 76, _do_restore),
                ("purge", "🧹", 78, _do_purge_vault),
                ("expire", "⏳", 76, _do_purge_expired),
                ("hist", "📜", 74, _show_history),
                ("report", "📄", 80, _do_export_report),
                ("trace", "🔎", 80, _do_trace_resurrection),
                ("dups", "📑", 88, _do_find_dups),
            ):
                b = btn_cls(
                    v_row, t_lf(k), cmd, icon=icon_ch, accent=(k == "vault"),
                    width=w, height=48, parent_bg=tb_bg,
                )
                b.pack(side="left", padx=(0, 3))
                btn_map[k] = b
    else:
        row3 = tk.Frame(top, bg=tb_bg)
        row3.pack(fill="x", pady=(6, 0))
        row4 = tk.Frame(top, bg=tb_bg)
        row4.pack(fill="x", pady=(6, 0))
        extra_frames.extend([top, row1, row2, row3, row4])
        rows_spec = (
            (row2, 5, (
                ("diag", _run_diagnose, 86), ("quar", _do_quarantine, 88),
                ("vault", _show_vault, 88), ("restore", _do_restore, 86),
                ("delete", _do_delete, 86), ("purge", _do_purge_vault, 94),
                ("reboot", _do_reboot, 98),
            )),
            (row3, 6, (
                ("trace", _do_trace_resurrection, 96),
                ("dups", _do_find_dups, 112),
                ("hist", _show_history, 86), ("ai", _do_ai_summary, 96),
            )),
            (row4, 6, (
                ("copy_sha", _do_copy_sha, 106), ("vt", _do_vt, 90),
                ("expire", _do_purge_expired, 92),
                ("report", _do_export_report, 96),
            )),
        )
        for r_frame, pad, items in rows_spec:
            for k, cmd, w in items:
                b = btn_cls(
                    r_frame, t_lf(k), cmd, accent=(k in {"diag", "quar"}),
                    width=w, height=28, parent_bg=tb_bg,
                )
                b.pack(side="left", padx=(0, pad))
                btn_map[k] = b
        chk_ro = tk.Checkbutton(
            row3, text=t_lf("ro"), variable=readonly_var,
            bg=tb_bg, fg=colors["fg"], selectcolor=entry_bg,
            activebackground=tb_bg, font=font_ui,
        )
        chk_ro.pack(side="left", padx=(4, 0))
        if on_open_pc_audit is not None:
            def _open_pc() -> None:
                if close_on_pc_audit:
                    owner.destroy()
                on_open_pc_audit()

            b_pc = btn_cls(
                row3, t_lf("pc"), _open_pc,
                width=98, height=28, parent_bg=tb_bg,
            )
            b_pc.pack(side="right")
            btn_map["pc"] = b_pc

    def _apply_lang(new_lang: str) -> None:
        cur_lang[0] = new_lang
        if isinstance(container, tk.Toplevel):
            container.title(t_lf("title"))
        lbl_target.configure(text=t_lf("target"))
        chk_ro.configure(text=t_lf("ro"))
        for key, btn in btn_map.items():
            if key == "vault_menu":
                btn.set_text(f"{t_lf('vault')} ▾")
            elif key == "tools_menu":
                btn.set_text(f"{t_lf('trace')} ▾")
            else:
                btn.set_text(t_lf(key))

    def _apply_theme(new_colors: dict[str, str]) -> None:
        cur_colors[0] = dict(new_colors)
        new_tb_bg = new_colors["card"] if is_ribbon else new_colors["panel"]
        new_entry_bg = new_colors["input"] if is_ribbon else new_colors["card"]
        container.configure(bg=new_colors["bg"])
        body.configure(bg=new_colors["bg"])
        row1.configure(bg=new_tb_bg)
        for f in extra_frames:
            f.configure(bg=new_tb_bg)
        lbl_target.configure(bg=new_tb_bg, fg=new_colors["muted"] if is_ribbon else new_colors["fg"])
        ent.configure(
            bg=new_entry_bg, fg=new_colors["fg"], insertbackground=new_colors["fg"]
        )
        chk_ro.configure(
            bg=new_tb_bg, fg=new_colors["fg"],
            selectcolor=new_entry_bg, activebackground=new_tb_bg,
        )
        txt.configure(bg=new_entry_bg, fg=new_colors["fg"], insertbackground=new_colors["fg"])
        for btn in btn_map.values():
            btn.apply_theme(new_colors, new_tb_bg)

    def _set_target_file(target_path: Path | None, *, run_diagnose: bool = True) -> None:
        if target_path is not None:
            path_var.set(str(target_path))
            if run_diagnose:
                _run_diagnose()

    def _update_llm_context(
        new_url: str,
        new_model: str,
        new_report: dict[str, Any] | None,
    ) -> None:
        cur_llm[0] = new_url
        cur_llm[1] = new_model
        cur_llm[2] = new_report

    container.apply_language = _apply_lang  # type: ignore[attr-defined]
    container.apply_theme = _apply_theme  # type: ignore[attr-defined]
    container.set_target_file = _set_target_file  # type: ignore[attr-defined]
    container.update_llm_context = _update_llm_context  # type: ignore[attr-defined]
    if initial_file is not None:
        _run_diagnose()
    return container


def open_locked_file_dialog(
    parent: tk.Misc,
    *,
    initial_file: Path | None = None,
    colors: dict[str, str],
    app_dir: Path,
    btn_cls: Any,
    font_ui: tuple[str, int],
    font_mono: tuple[str, int],
    llm_url: str = "",
    llm_model: str = "",
    lang: str = "ko",
    triage_report: dict[str, Any] | None = None,
    on_open_pc_audit: Callable[[], None] | None = None,
) -> tk.Toplevel:
    """Open the Locked File Manager modal window."""
    win = tk.Toplevel(parent)
    win.title(tr_lf(lang, "title"))
    win.geometry("760x540")
    win.minsize(720, 460)
    win.configure(bg=colors["bg"])
    win.transient(parent)
    return build_locked_file_panel(  # type: ignore[return-value]
        win,
        dialog_parent=win,
        initial_file=initial_file,
        colors=colors,
        app_dir=app_dir,
        btn_cls=btn_cls,
        font_ui=font_ui,
        font_mono=font_mono,
        llm_url=llm_url,
        llm_model=llm_model,
        lang=lang,
        triage_report=triage_report,
        on_open_pc_audit=on_open_pc_audit,
        close_on_pc_audit=True,
    )
