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
    cur_lang = [lang]
    t_lf = lambda k: tr_lf(cur_lang[0], k)
    win = tk.Toplevel(parent)
    win.title(t_lf("title"))
    win.geometry("760x540")
    win.minsize(720, 460)
    win.configure(bg=colors["bg"])
    win.transient(parent)

    path_var = tk.StringVar(value=str(initial_file) if initial_file else "")
    readonly_var = tk.BooleanVar(value=False)
    last_diag: dict[str, Any] = {}

    # 1단: 상단 툴바 (경로 선택 + 핵심 액션 버튼)
    top = tk.Frame(win, bg=colors["panel"], padx=10, pady=8)
    top.pack(fill="x", padx=10, pady=(10, 6))

    row1 = tk.Frame(top, bg=colors["panel"])
    row1.pack(fill="x")
    lbl_target = tk.Label(
        row1, text=t_lf("target"), bg=colors["panel"],
        fg=colors["fg"], font=font_ui,
    )
    lbl_target.pack(side="left", padx=(0, 6))
    ent = tk.Entry(
        row1,
        textvariable=path_var,
        bg=colors["card"],
        fg=colors["fg"],
        insertbackground=colors["fg"],
        font=font_ui,
    )
    ent.pack(side="left", fill="x", expand=True, padx=(0, 6))

    def _browse() -> None:
        sel = filedialog.askopenfilename(parent=win, title="잠긴 파일 선택")
        if sel:
            path_var.set(sel)
            _run_diagnose()

    btn_browse = btn_cls(
        row1, t_lf("browse"), _browse, width=82, height=28,
        parent_bg=colors["panel"],
    )
    btn_browse.pack(side="left")

    row2 = tk.Frame(top, bg=colors["panel"])
    row2.pack(fill="x", pady=(8, 0))

    # 2단: 본문 결과 영역
    body = tk.Frame(win, bg=colors["bg"])
    body.pack(fill="both", expand=True, padx=10, pady=(0, 10))
    txt = tk.Text(
        body,
        bg=colors["card"],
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
            messagebox.showwarning("안내", "먼저 대상 파일을 선택하세요.", parent=win)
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
            win, _run_diagnose(), "안전 격리 확인", "안전 격리 (백업 이동)",
            lambda p: quarantine_file(p, _vault_dir(), app_dir=app_dir),
            {"quarantined", "partial_quarantine"}, "quarantine",
            "격리 결과", lambda: _run_diagnose(),
        )

    def _do_delete() -> None:
        run_confirmed_file_op(
            win, _run_diagnose(), "일반 삭제 확인", "일반 삭제 (재시도 포함)",
            lambda p: delete_file_safely(
                p, clear_readonly=readonly_var.get(), app_dir=app_dir
            ),
            {"deleted"}, "deleted", "삭제 결과", lambda: _run_diagnose(),
        )

    def _do_reboot() -> None:
        run_confirmed_file_op(
            win, _run_diagnose(), "재부팅 삭제 예약 확인",
            "다음 Windows 재부팅 시 삭제 예약",
            lambda p: schedule_delete_on_reboot(p, app_dir=app_dir),
            {"scheduled_reboot"}, "reboot_delete", "예약 결과",
        )

    def _do_trace_resurrection() -> None:
        target = _current_target()
        if target is None:
            return
        sha = str(last_diag.get("sha256") or "")
        run_trace_async(win, target, sha, _set_output)

    def _do_find_dups() -> None:
        diag = last_diag if last_diag.get("sha256") else _run_diagnose()
        sha = str((diag or {}).get("sha256") or "")
        if not sha:
            messagebox.showwarning(
                "안내", "SHA-256 해시를 계산할 수 있어야 검색 가능합니다.", parent=win
            )
            return
        sel = filedialog.askdirectory(parent=win, title="사본 검색 폴더 선택")
        if not sel:
            return
        run_find_dups_async(win, sha, Path(sel), _set_output)

    def _resolve_diag(target: Path) -> dict[str, Any]:
        if last_diag.get("path") == str(target):
            return last_diag
        return diagnose_locked_file(target, app_dir=app_dir)

    def _do_ai_summary() -> None:
        target = _current_target()
        if target is not None:
            run_ai_summary_async(
                win, target, _resolve_diag(target), llm_url, llm_model,
                cur_lang[0], _set_output, triage_report=triage_report,
            )

    def _show_history() -> None:
        _set_output(format_history_text(load_locked_file_history()))
    def _vault_dir() -> Path:
        return app_dir / "quarantine"
    def _show_vault() -> None:
        _set_output(format_vault_list_text(list_vault_items(_vault_dir())))
    def _do_restore() -> None:
        if confirm_and_restore(win, _vault_dir(), colors, btn_cls, font_mono):
            _show_vault()
    def _do_purge_vault() -> None:
        if confirm_and_purge(win, _vault_dir(), colors, btn_cls, font_mono):
            _show_vault()
    def _do_purge_expired() -> None:
        if confirm_and_purge_expired(win, _vault_dir()):
            _show_vault()

    def _get_active_sha256() -> str:
        sha = str(last_diag.get("sha256") or "").strip()
        if not sha and path_var.get().strip():
            sha = str((_run_diagnose() or {}).get("sha256") or "").strip()
        if not sha:
            messagebox.showwarning(
                "안내", "먼저 파일을 선택해 SHA-256을 계산하세요.", parent=win
            )
        return sha

    def _do_copy_sha() -> None:
        sha = _get_active_sha256()
        if sha:
            copy_sha_to_clipboard(win, sha)
    def _do_vt() -> None:
        sha = _get_active_sha256()
        if sha:
            open_vt_lookup(sha)
    def _do_export_report() -> None:
        target = _current_target()
        if target is not None:
            export_dialog_report(win, target, _resolve_diag(target))

    btn_map: dict[str, Any] = {"browse": btn_browse}
    row3 = tk.Frame(top, bg=colors["panel"])
    row3.pack(fill="x", pady=(6, 0))
    row4 = tk.Frame(top, bg=colors["panel"])
    row4.pack(fill="x", pady=(6, 0))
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
                width=w, height=28, parent_bg=colors["panel"],
            )
            b.pack(side="left", padx=(0, pad))
            btn_map[k] = b
    chk_ro = tk.Checkbutton(
        row3, text=t_lf("ro"), variable=readonly_var,
        bg=colors["panel"], fg=colors["fg"], selectcolor=colors["card"],
        activebackground=colors["panel"], font=font_ui,
    )
    chk_ro.pack(side="left", padx=(4, 0))
    if on_open_pc_audit is not None:
        b_pc = btn_cls(
            row3, t_lf("pc"), lambda: (win.destroy(), on_open_pc_audit()),
            width=98, height=28, parent_bg=colors["panel"],
        )
        b_pc.pack(side="right")
        btn_map["pc"] = b_pc

    def _apply_lang(new_lang: str) -> None:
        cur_lang[0] = new_lang
        win.title(t_lf("title"))
        lbl_target.configure(text=t_lf("target"))
        chk_ro.configure(text=t_lf("ro"))
        for key, btn in btn_map.items():
            btn.set_text(t_lf(key))
    win.apply_language = _apply_lang  # type: ignore[attr-defined]
    if initial_file is not None:
        _run_diagnose()
    return win
