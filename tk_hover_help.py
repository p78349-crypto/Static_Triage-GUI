"""Reusable Tkinter hover and click help controller."""

from __future__ import annotations

import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk
from typing import Callable, Hashable


HelpProvider = Callable[[Hashable], str]


class TkHoverHelp:
    def __init__(
        self,
        label: tk.Label,
        variable: tk.StringVar,
        *,
        default_provider: Callable[[], str],
        text_provider: HelpProvider,
        label_provider: Callable[[tk.Widget], str] | None = None,
    ) -> None:
        self.label = label
        self.variable = variable
        self.default_provider = default_provider
        self.text_provider = text_provider
        self.label_provider = label_provider or self._default_label
        self._full_text = ""
        self._pinned: tuple[str, Hashable] | None = None
        self._notebook_keys: dict[ttk.Notebook, Callable[[int], Hashable]] = {}
        self.label.bind("<Configure>", self._fit, add="+")
        self.label.master.bind("<Configure>", self._fit, add="+")
        self.restore()

    @staticmethod
    def _default_label(widget: tk.Widget) -> str:
        private_text = getattr(widget, "_text", None)
        if private_text is not None:
            return str(private_text)
        try:
            text = widget.cget("text")
        except tk.TclError:
            text = ""
        return str(text) if text else widget.winfo_name()

    def register_widget(
        self,
        widget: tk.Widget,
        key: Hashable,
    ) -> None:
        widget.bind(
            "<Enter>",
            lambda _event, k=key: self.show(("widget", k)),
            add="+",
        )
        widget.bind("<Leave>", lambda _event: self.restore(), add="+")
        widget.bind(
            "<ButtonRelease-1>",
            lambda _event, k=key: self.pin(("widget", k)),
            add="+",
        )

    def register_notebook(
        self,
        notebook: ttk.Notebook,
        key_provider: Callable[[int], Hashable | None],
    ) -> None:
        self._notebook_keys[notebook] = key_provider
        notebook.bind(
            "<Motion>",
            lambda event, nb=notebook: self._notebook_motion(nb, event),
            add="+",
        )
        notebook.bind("<Leave>", lambda _event: self.restore(), add="+")
        notebook.bind(
            "<ButtonRelease-1>",
            lambda event, nb=notebook: self._notebook_pin(nb, event),
            add="+",
        )

    def _notebook_key(
        self,
        notebook: ttk.Notebook,
        x: int,
        y: int,
    ) -> Hashable | None:
        try:
            index = int(notebook.index(f"@{x},{y}"))
        except (tk.TclError, ValueError):
            return None
        provider = self._notebook_keys.get(notebook)
        return provider(index) if provider is not None else None

    def _notebook_motion(
        self,
        notebook: ttk.Notebook,
        event: tk.Event,
    ) -> None:
        key = self._notebook_key(notebook, event.x, event.y)
        if key is None:
            self.restore()
        else:
            self.show(("tab", key))

    def _notebook_pin(
        self,
        notebook: ttk.Notebook,
        event: tk.Event,
    ) -> None:
        key = self._notebook_key(notebook, event.x, event.y)
        if key is not None:
            self.pin(("tab", key))

    def show(
        self,
        key: tuple[str, Hashable],
    ) -> None:
        self._set_text(self.text_provider(key))

    def pin(
        self,
        key: tuple[str, Hashable],
    ) -> None:
        self._pinned = key
        self.show(key)

    def restore(self) -> None:
        if self._pinned is None:
            self._set_text(self.default_provider())
        else:
            self.show(self._pinned)

    def refresh_language(self) -> None:
        self.restore()

    def set_text(self, text: str) -> None:
        self._set_text(text)

    def _set_text(self, text: str) -> None:
        self._full_text = text
        self._fit()

    def _fit(self, _event: tk.Event | None = None) -> None:
        width = self.label.winfo_width()
        if width <= 1 and self.label.master.winfo_width() > 1:
            width = max(240, int(self.label.master.winfo_width() * 0.70))
        max_width = max(160, width - 12)
        font = tkfont.Font(font=self.label.cget("font"))
        if font.measure(self._full_text) <= max_width:
            self.variable.set(self._full_text)
            return
        ellipsis = "…"
        max_content = max_width - font.measure(ellipsis)
        low = 0
        high = len(self._full_text)
        while low < high:
            middle = (low + high + 1) // 2
            if font.measure(self._full_text[:middle]) <= max_content:
                low = middle
            else:
                high = middle - 1
        self.variable.set(self._full_text[:low].rstrip() + ellipsis)
