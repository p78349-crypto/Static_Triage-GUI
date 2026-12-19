"""Lightweight in-app background watcher for resurrection watchlist."""

from __future__ import annotations

import tkinter as tk
from pathlib import Path
from typing import Any, Callable

from locked_file_manager.resurrection_watch import (
    check_resurrections,
    load_watch_list,
)


class ResurrectionBgWatcher:
    """Poll resurrection watchlist lightly while app is running."""

    def __init__(
        self,
        root: tk.Misc,
        *,
        on_resurrected: Callable[[list[dict[str, Any]]], None],
        watch_path: Path | None = None,
        interval_ms: int = 15000,
    ) -> None:
        self._root = root
        self._on_resurrected = on_resurrected
        self._watch_path = watch_path
        self._interval_ms = interval_ms
        self._after_id: str | None = None
        self._alerted_keys: set[str] = set()
        self._stopped = False

    def start(self) -> None:
        """Start periodic lightweight checks."""
        if self._stopped:
            return
        self._schedule_next()

    def stop(self) -> None:
        """Cancel scheduled checks cleanly."""
        self._stopped = True
        if self._after_id is not None:
            try:
                self._root.after_cancel(self._after_id)
            except tk.TclError:
                pass
            self._after_id = None

    def _schedule_next(self) -> None:
        if self._stopped:
            return
        try:
            self._after_id = self._root.after(self._interval_ms, self._tick)
        except tk.TclError:
            self._after_id = None

    def _tick(self) -> None:
        self._after_id = None
        if self._stopped:
            return
        try:
            items = load_watch_list(self._watch_path)
            if items:
                res = check_resurrections(self._watch_path)
                fresh: list[dict[str, Any]] = []
                for hit in res.get("resurrected") or []:
                    key = f"{hit.get('path')}|{hit.get('current_sha256')}"
                    if key not in self._alerted_keys:
                        self._alerted_keys.add(key)
                        fresh.append(hit)
                if fresh:
                    self._on_resurrected(fresh)
        except Exception:
            pass
        self._schedule_next()
