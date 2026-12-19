"""Dialog helper actions for report export, VirusTotal, and AI summary."""

from __future__ import annotations

import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Any, Callable

from locked_file_manager.ai_advisor import query_locked_file_ai_summary
from locked_file_manager.diagnose import diagnose_locked_file
from locked_file_manager.extras import (
    export_incident_report,
    open_virustotal_hash,
)
from locked_file_manager.formatters import (
    format_dups_text,
    format_trace_text,
)
from locked_file_manager.history import load_locked_file_history
from locked_file_manager.persistence import trace_persistence_references
from locked_file_manager.resurrection_watch import (
    check_resurrections,
    find_duplicate_hashes,
    register_watch_target,
)


def run_ai_summary_async(
    win: tk.Toplevel,
    target: Path,
    diag: dict[str, Any],
    llm_url: str,
    llm_model: str,
    lang: str,
    set_output: Callable[[str], None],
    triage_report: dict[str, Any] | None = None,
) -> None:
    """Query local LLM in background and update dialog if still open."""
    set_output("로컬 LLM에 원인 요약을 요청하는 중입니다...")

    def _worker() -> None:
        trace = trace_persistence_references(
            target, sha256=str(diag.get("sha256") or "")
        )
        summary = query_locked_file_ai_summary(
            diag,
            trace,
            llm_url,
            llm_model,
            history=load_locked_file_history(),
            triage_report=triage_report,
            lang=lang,
        )

        def _apply() -> None:
            if win.winfo_exists():
                set_output("=== 로컬 LLM 원인 요약 ===\n\n" + summary)

        try:
            win.after(0, _apply)
        except tk.TclError:
            pass

    threading.Thread(target=_worker, daemon=True).start()


def export_dialog_report(
    win: tk.Toplevel,
    target: Path,
    diag: dict[str, Any],
) -> None:
    """Prompt save path and export 1-page .txt/.json report."""
    trace = trace_persistence_references(
        target, sha256=str(diag.get("sha256") or "")
    )
    sel = filedialog.asksaveasfilename(
        parent=win,
        title="진단 리포트 저장",
        defaultextension=".txt",
        filetypes=[("Text", "*.txt"), ("JSON", "*.json")],
        initialfile=f"locked_file_report_{target.name}.txt",
    )
    if not sel:
        return
    saved = export_incident_report(
        Path(sel), diag, trace, load_locked_file_history()
    )
    messagebox.showinfo(
        "저장 완료", f"리포트 저장 완료:\n{saved}", parent=win
    )


def copy_sha_to_clipboard(win: tk.Toplevel, sha: str) -> None:
    """Copy SHA-256 hash to clipboard."""
    win.clipboard_clear()
    win.clipboard_append(sha)
    messagebox.showinfo("복사 완료", f"SHA-256 복사됨:\n{sha}", parent=win)


def open_vt_lookup(sha: str) -> None:
    """Open VirusTotal hash search page."""
    open_virustotal_hash(sha)


def confirm_file_action(
    win: tk.Toplevel, title: str, action_label: str, diag: dict[str, Any]
) -> bool:
    """Ask explicit user confirmation showing full path and SHA-256."""
    msg = (
        f"다음 파일에 대해 [{action_label}] 작업을 실행할까요?\n\n"
        f"전체 경로:\n{diag.get('path')}\n\n"
        f"SHA-256:\n{diag.get('sha256') or '(계산 불가)'}\n\n"
        "실행 후 결과는 이력에 기록됩니다."
    )
    return bool(messagebox.askyesno(title, msg, parent=win))


def run_confirmed_file_op(
    win: tk.Toplevel,
    diag: dict[str, Any] | None,
    title: str,
    label: str,
    fn: Callable[[Path], dict[str, Any]],
    watch_ok: set[str],
    reason: str,
    res_title: str,
    on_done: Callable[[], None] | None = None,
) -> None:
    """Confirm, execute file operation, update watchlist, and show result."""
    if not diag or not diag.get("exists") or diag.get("protected"):
        return
    if not confirm_file_action(win, title, label, diag):
        return
    res = fn(Path(diag["path"]))
    if res["status"] in watch_ok:
        register_watch_target(
            diag["path"], res.get("sha256", ""), reason=reason
        )
    messagebox.showinfo(
        res_title, f"[{res['status']}] {res['detail']}", parent=win
    )
    if on_done is not None:
        on_done()


def run_trace_async(
    win: tk.Toplevel,
    target: Path,
    sha256: str,
    set_output: Callable[[str], None],
) -> None:
    """Run persistence trace and watchlist check in background thread."""
    set_output("지속성 단서 및 재생성 감시 명단을 점검하는 중입니다...")

    def _worker() -> None:
        trace = trace_persistence_references(target, sha256=sha256)
        watch_res = check_resurrections()

        def _apply() -> None:
            if win.winfo_exists():
                set_output(format_trace_text(trace, watch_res))

        try:
            win.after(0, _apply)
        except tk.TclError:
            pass

    threading.Thread(target=_worker, daemon=True).start()


def run_find_dups_async(
    win: tk.Toplevel,
    sha256: str,
    search_dir: Path,
    set_output: Callable[[str], None],
) -> None:
    """Scan selected folder for duplicate SHA-256 in background thread."""
    set_output(f"동일 SHA-256 사본을 검색하는 중입니다...\n대상: {search_dir}")

    def _worker() -> None:
        res = find_duplicate_hashes(sha256, search_dir)

        def _apply() -> None:
            if win.winfo_exists():
                set_output(format_dups_text(sha256, str(search_dir), res))

        try:
            win.after(0, _apply)
        except tk.TclError:
            pass

    threading.Thread(target=_worker, daemon=True).start()
