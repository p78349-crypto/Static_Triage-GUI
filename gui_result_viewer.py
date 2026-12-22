"""Helpers for GUI result search, chunked loading, and web preview."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
from typing import Any
import webbrowser

from local_triage import export_html_bundle

CHUNK_THRESHOLD = 120_000
CHUNK_SIZE = 40_000


def find_text_matches(widget: Any, query: str) -> list[tuple[str, str]]:
    """Find all case-insensitive matches in a tk.Text widget."""
    widget.tag_remove("search_hit", "1.0", "end")
    widget.tag_remove("search_cur", "1.0", "end")
    q = (query or "").strip()
    if not q:
        return []
    matches: list[tuple[str, str]] = []
    start = "1.0"
    while True:
        pos = widget.search(q, start, stopindex="end", nocase=True)
        if not pos:
            break
        end = f"{pos}+{len(q)}c"
        widget.tag_add("search_hit", pos, end)
        matches.append((pos, end))
        start = end
    widget.tag_configure("search_hit", background="#fde047", foreground="#111")
    widget.tag_configure("search_cur", background="#fb923c", foreground="#111")
    return matches


def focus_match(
    widget: Any,
    matches: list[tuple[str, str]],
    index: int,
) -> int:
    """Highlight and scroll to match at index; returns normalized index."""
    if not matches:
        return -1
    norm = index % len(matches)
    start, end = matches[norm]
    widget.tag_remove("search_cur", "1.0", "end")
    widget.tag_add("search_cur", start, end)
    widget.see(start)
    return norm


def build_web_preview(
    report: dict[str, Any],
    ai_text: str = "",
    *,
    lang: str = "ko",
) -> Path:
    """Export report to a temp HTML bundle and return its index path."""
    preview_dir = Path(tempfile.gettempdir()) / "static_triage_preview"
    preview_dir.mkdir(parents=True, exist_ok=True)
    target = preview_dir / "triage_preview.html"
    written = export_html_bundle(
        target, report, ai_text, lang=lang, always_split=True
    )
    return written[0]


def open_in_browser(path: Path) -> None:
    """Open local HTML file in the system default web browser."""
    if os.name == "nt":
        os.startfile(str(path))  # type: ignore[attr-defined]
    else:
        webbrowser.open(path.as_uri())
