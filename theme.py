"""5종 표준 테마, 8px 라운드 버튼 및 설정(settings.json) 저장 모듈."""

from __future__ import annotations

import json
import sys
import tkinter as tk
from pathlib import Path
from tkinter import ttk
from typing import Any, Callable

SETTINGS_PATH = (
    Path(sys.executable).resolve().parent / "settings.json"
    if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parent / "settings.json"
)

THEMES: dict[str, dict[str, str]] = {
    "다크": {
        "bg": "#181A1F",
        "panel": "#21252B",
        "card": "#1B1F26",
        "btn": "#2B3038",
        "hover": "#353B45",
        "accent": "#4F9CF9",
        "accent_hover": "#6BAEFB",
        "accent_fg": "#FFFFFF",
        "fg": "#E2E6ED",
        "muted": "#8B949E",
        "border": "#2D323B",
        "input": "#1E2228",
        "success": "#16A34A",
        "warn": "#D97706",
        "danger": "#DC2626",
    },
    "노드 오로라": {
        "bg": "#1E242E",
        "panel": "#29313E",
        "card": "#232A36",
        "btn": "#323C4C",
        "hover": "#3E4A5E",
        "accent": "#38BDF8",
        "accent_hover": "#56CCF9",
        "accent_fg": "#FFFFFF",
        "fg": "#ECEFF4",
        "muted": "#94A3B8",
        "border": "#434C5E",
        "input": "#1B212B",
        "success": "#16A34A",
        "warn": "#D97706",
        "danger": "#DC2626",
    },
    "웜 차콜": {
        "bg": "#191817",
        "panel": "#242220",
        "card": "#1F1D1B",
        "btn": "#302D2A",
        "hover": "#3D3935",
        "accent": "#10B981",
        "accent_hover": "#34D399",
        "accent_fg": "#FFFFFF",
        "fg": "#F5F3EF",
        "muted": "#A8A29E",
        "border": "#44403C",
        "input": "#1C1A18",
        "success": "#10B981",
        "warn": "#D97706",
        "danger": "#DC2626",
    },
    "세피아": {
        "bg": "#F6F0E4",
        "panel": "#EFE7D6",
        "card": "#FBF7EE",
        "btn": "#EAE0CC",
        "hover": "#E8D3A2",
        "accent": "#8C5A2B",
        "accent_hover": "#A36B36",
        "accent_fg": "#FFFFFF",
        "fg": "#2D241C",
        "muted": "#7A6D5D",
        "border": "#D8CCB8",
        "input": "#FFFFFF",
        "success": "#15803D",
        "warn": "#B45309",
        "danger": "#B91C1C",
    },
    "라이트": {
        "bg": "#FFFFFF",
        "panel": "#F6F8FA",
        "card": "#FFFFFF",
        "btn": "#EEF2F6",
        "hover": "#DDEEFF",
        "accent": "#2563EB",
        "accent_hover": "#3B82F6",
        "accent_fg": "#FFFFFF",
        "fg": "#1F2328",
        "muted": "#656D76",
        "border": "#D8DEE4",
        "input": "#FFFFFF",
        "success": "#16A34A",
        "warn": "#D97706",
        "danger": "#DC2626",
    },
}

FONT_UI = ("맑은 고딕", 9)
FONT_BOLD = ("맑은 고딕", 9, "bold")
FONT_TITLE = ("맑은 고딕", 11, "bold")
FONT_MONO = ("Consolas", 9)


def load_settings() -> dict[str, Any]:
    try:
        if SETTINGS_PATH.is_file():
            data = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {"theme": "다크", "lang": "ko"}


def save_settings(theme: str, lang: str, extra_settings: dict[str, Any] | None = None) -> None:
    data: dict[str, Any] = {"theme": theme, "lang": lang}
    if extra_settings:
        data.update(extra_settings)
    SETTINGS_PATH.write_text(
        json.dumps(data, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def apply_ttk_theme(root: tk.Tk, theme_name: str) -> dict[str, str]:
    t = THEMES.get(theme_name, THEMES["다크"])
    root.configure(bg=t["bg"])
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    style.configure("TNotebook", background=t["bg"], borderwidth=0)
    style.configure(
        "TNotebook.Tab",
        background=t["btn"],
        foreground=t["muted"],
        padding=(12, 6),
        font=FONT_BOLD,
        borderwidth=0,
    )
    style.map(
        "TNotebook.Tab",
        background=[("selected", t["accent"])],
        foreground=[("selected", t["accent_fg"])],
    )
    return t


def _draw_rounded_rect(
    canvas: tk.Canvas,
    x1: int,
    y1: int,
    x2: int,
    y2: int,
    radius: int,
    **kwargs,
) -> int:
    r = min(radius, (x2 - x1) // 2, (y2 - y1) // 2)
    points = [
        x1 + r, y1,
        x2 - r, y1,
        x2, y1,
        x2, y1 + r,
        x2, y2 - r,
        x2, y2,
        x2 - r, y2,
        x1 + r, y2,
        x1, y2,
        x1, y2 - r,
        x1, y1 + r,
        x1, y1,
    ]
    return canvas.create_polygon(points, smooth=True, splinesteps=24, **kwargs)


class RoundedButton(tk.Canvas):
    """반경 8px 라운드 모서리가 적용된 테마 대응 커스텀 버튼."""

    def __init__(
        self,
        parent: tk.Widget,
        text: str,
        command: Callable[[], None] | None = None,
        *,
        accent: bool = False,
        width: int = 100,
        height: int = 28,
        radius: int = 8,
        parent_bg: str = "#181A1F",
    ) -> None:
        super().__init__(
            parent,
            width=width,
            height=height,
            bg=parent_bg,
            highlightthickness=0,
            bd=0,
            cursor="hand2",
        )
        self._text = text
        self._command = command
        self._accent = accent
        self._enabled = True
        self._bg_color = "#2B3038"
        self._hover_color = "#353B45"
        self._fg_color = "#E2E6ED"
        self._disabled_bg = "#21252B"
        self._disabled_fg = "#8B949E"
        self._border_color = "#2D323B"
        self._override_bg: str | None = None

        self._rect = _draw_rounded_rect(
            self,
            1,
            1,
            width - 1,
            height - 1,
            radius,
            fill=self._bg_color,
            outline=self._border_color,
            width=1,
        )
        self._label = self.create_text(
            width // 2,
            height // 2,
            text=text,
            fill=self._fg_color,
            font=FONT_BOLD,
        )
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)
        self.bind("<ButtonRelease-1>", self._on_click)

    def apply_theme(self, t: dict[str, str], parent_bg: str) -> None:
        self.configure(bg=parent_bg)
        if self._accent:
            self._bg_color = t["accent"]
            self._hover_color = t["accent_hover"]
            self._fg_color = t["accent_fg"]
            self._border_color = t["accent"]
        else:
            self._bg_color = t["btn"]
            self._hover_color = t["hover"]
            self._fg_color = t["fg"]
            self._border_color = t["border"]
        self._disabled_bg = t["panel"]
        self._disabled_fg = t["muted"]
        fill = self._override_bg or (self._bg_color if self._enabled else self._disabled_bg)
        self.itemconfigure(self._rect, fill=fill, outline=self._border_color)
        self.itemconfigure(self._label, fill=self._fg_color if self._enabled else self._disabled_fg)

    def set_override_fill(self, color: str | None) -> None:
        self._override_bg = color
        fill = color or (self._bg_color if self._enabled else self._disabled_bg)
        self.itemconfigure(self._rect, fill=fill)

    def _on_enter(self, _event: tk.Event) -> None:
        if self._enabled and not self._override_bg:
            self.itemconfigure(self._rect, fill=self._hover_color)

    def _on_leave(self, _event: tk.Event) -> None:
        if self._enabled and not self._override_bg:
            self.itemconfigure(self._rect, fill=self._bg_color)

    def _on_click(self, _event: tk.Event) -> None:
        if self._enabled and self._command:
            self._command()

    def set_text(self, text: str) -> None:
        self._text = text
        self.itemconfigure(self._label, text=text)

    def set_enabled(self, enabled: bool) -> None:
        self._enabled = enabled
        self.configure(cursor="hand2" if enabled else "arrow")
        fill = self._override_bg or (self._bg_color if enabled else self._disabled_bg)
        self.itemconfigure(self._rect, fill=fill)
        self.itemconfigure(self._label, fill=self._fg_color if enabled else self._disabled_fg)
