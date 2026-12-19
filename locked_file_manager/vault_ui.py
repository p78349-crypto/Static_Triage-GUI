"""Vault picker and restore/purge UI helpers."""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from tkinter import messagebox
from typing import Any

from locked_file_manager.vault import (
    list_vault_items,
    purge_from_vault,
    restore_from_vault,
)
from locked_file_manager.vault_expiry import (
    DEFAULT_RETENTION_DAYS,
    find_expired_vault_items,
    purge_expired_vault_items,
)


def pick_vault_item(
    parent: tk.Misc,
    vault_dir: Path,
    title: str,
    colors: dict[str, str],
    btn_cls: Any,
    font_mono: tuple[str, int],
) -> dict[str, Any] | None:
    """Show a modal listbox to pick a quarantined vault item."""
    items = list_vault_items(vault_dir)
    if not items:
        messagebox.showinfo(
            "안내", "보안 격리 보관함이 비어 있습니다.", parent=parent
        )
        return None
    chosen: dict[str, Any] = {}
    pop = tk.Toplevel(parent)
    pop.title(title)
    pop.geometry("560x280")
    pop.configure(bg=colors["bg"])
    pop.transient(parent)
    pop.grab_set()
    lb = tk.Listbox(pop, bg=colors["card"], fg=colors["fg"], font=font_mono)
    lb.pack(fill="both", expand=True, padx=10, pady=10)
    for it in items:
        lb.insert(
            "end",
            f"[{str(it.get('vault_id', ''))[:8]}] "
            f"{it.get('original_name')} — {it.get('original_path')}",
        )
    lb.selection_set(0)

    def _ok() -> None:
        sel = lb.curselection()
        if sel:
            chosen.update(items[int(sel[0])])
        pop.destroy()

    btn_cls(
        pop, "선택 확인", _ok, width=96, height=28, parent_bg=colors["bg"]
    ).pack(pady=(0, 10))
    pop.wait_window()
    return chosen or None


def confirm_and_restore(
    parent: tk.Misc,
    vault_dir: Path,
    colors: dict[str, str],
    btn_cls: Any,
    font_mono: tuple[str, int],
) -> bool:
    """Confirm risk warning and restore selected vault item."""
    item = pick_vault_item(
        parent, vault_dir, "복원할 격리 파일 선택", colors, btn_cls, font_mono
    )
    if not item:
        return False
    warn_msg = (
        "[위험 경고] 격리된 파일은 의심/잠금 파일입니다.\n"
        "복원하면 다시 실행 가능한 상태가 됩니다.\n\n"
        f"원본 경로: {item.get('original_path')}\n"
        f"SHA-256: {item.get('sha256')}\n\n"
        "정말로 복원하시겠습니까?"
    )
    if not messagebox.askyesno("선택 복원 위험 경고", warn_msg, parent=parent):
        return False
    res = restore_from_vault(vault_dir, str(item["vault_id"]))
    messagebox.showinfo(
        "복원 결과", f"[{res['status']}] {res['detail']}", parent=parent
    )
    return True


def confirm_and_purge(
    parent: tk.Misc,
    vault_dir: Path,
    colors: dict[str, str],
    btn_cls: Any,
    font_mono: tuple[str, int],
) -> bool:
    """Confirm and permanently delete selected vault item."""
    item = pick_vault_item(
        parent,
        vault_dir,
        "금고에서 영구 삭제할 항목 선택",
        colors,
        btn_cls,
        font_mono,
    )
    if not item:
        return False
    msg = (
        "격리 보관함에서 다음 항목을 영구 삭제할까요?\n\n"
        f"파일명: {item.get('original_name')}\n"
        f"SHA-256: {item.get('sha256')}\n"
        "삭제 후에는 복원할 수 없습니다."
    )
    if not messagebox.askyesno("금고 영구 삭제", msg, parent=parent):
        return False
    res = purge_from_vault(vault_dir, str(item["vault_id"]))
    messagebox.showinfo("영구 삭제", res["detail"], parent=parent)
    return True


def confirm_and_purge_expired(parent: tk.Misc, vault_dir: Path) -> bool:
    """Confirm and purge vault items older than DEFAULT_RETENTION_DAYS."""
    expired = find_expired_vault_items(
        list_vault_items(vault_dir), max_age_days=DEFAULT_RETENTION_DAYS
    )
    if not expired:
        messagebox.showinfo(
            "안내",
            f"{DEFAULT_RETENTION_DAYS}일 이상 경과한 격리 항목이 없습니다.",
            parent=parent,
        )
        return False
    msg = (
        f"{DEFAULT_RETENTION_DAYS}일 이상 보관된 격리 항목 "
        f"{len(expired)}건을 영구 정리할까요?\n"
        "정리 후에는 복원할 수 없습니다."
    )
    if not messagebox.askyesno("만료 항목 정리 확인", msg, parent=parent):
        return False
    res = purge_expired_vault_items(
        vault_dir, max_age_days=DEFAULT_RETENTION_DAYS
    )
    messagebox.showinfo(
        "만료 정리 완료",
        f"총 {res['purged_count']}건 정리 완료",
        parent=parent,
    )
    return True
