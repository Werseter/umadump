"""Windows app appearance for the optional Tkinter frontend."""
from __future__ import annotations

import ctypes
import sys
import tkinter as tk
from ctypes import wintypes
from tkinter import ttk

if sys.platform == "win32":
    import winreg

_PERSONALIZE = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
_SPI_GETHIGHCONTRAST = 0x0042
_HCF_HIGHCONTRASTON = 0x0001
_DWMWA_USE_IMMERSIVE_DARK_MODE = 20
_DARK_THEME = "umadump-dark"

_BACKGROUND = "#1c2028"
_FIELD = "#151920"
_BUTTON = "#2b323e"
_HOVER = "#374252"
_TEXT = "#eef1f7"
_MUTED = "#a3adbd"
_BORDER = "#515d71"
_SELECT = "#31547c"
_FOCUS = "#8ab8f0"


class _HighContrast(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.UINT), ("dwFlags", wintypes.DWORD), ("lpszDefaultScheme", wintypes.LPWSTR)]


def _windows_prefers_dark() -> bool:
    if sys.platform != "win32":
        return False

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _PERSONALIZE) as key:
            preference, kind = winreg.QueryValueEx(key, "AppsUseLightTheme")
    except OSError:
        return False

    if kind != winreg.REG_DWORD or preference != 0:
        return False

    contrast = _HighContrast(cbSize=ctypes.sizeof(_HighContrast))
    available = ctypes.windll.user32.SystemParametersInfoW(
            _SPI_GETHIGHCONTRAST, contrast.cbSize, ctypes.byref(contrast), 0)
    return bool(available and not (contrast.dwFlags & _HCF_HIGHCONTRASTON))


def _create_dark_theme(style: ttk.Style) -> None:
    # clam marks a ticked box with an X, which reads as "off"; drawing the X in the fill colour leaves a filled square.
    switch_fill = (("disabled", "selected", _MUTED), ("disabled", _BUTTON), ("selected", _FOCUS))
    style.theme_create(_DARK_THEME, parent="clam", settings={
        ".": {
            "configure": {"background": _BACKGROUND, "fieldbackground": _FIELD, "foreground": _TEXT,
                          "bordercolor": _BORDER, "lightcolor": _BACKGROUND, "darkcolor": _BACKGROUND,
                          "troughcolor": _FIELD, "selectbackground": _SELECT, "selectforeground": _TEXT},
            "map": {"background": [("disabled", _BACKGROUND), ("active", _HOVER)],
                    "foreground": [("disabled", _MUTED)]},
        },
        "TButton": {
            "configure": {"background": _BUTTON, "focuscolor": _FOCUS, "padding": (9, 4), "width": -9},
            "map": {"background": [("disabled", _BACKGROUND), ("pressed", _SELECT), ("active", _HOVER)],
                    "bordercolor": [("focus", _FOCUS)]},
        },
        "TCheckbutton": {
            "configure": {"indicatorbackground": _FIELD, "focuscolor": _FOCUS, "padding": 2},
            "map": {"indicatorbackground": switch_fill, "indicatorforeground": switch_fill},
        },
        "TEntry": {
            "configure": {"insertcolor": _TEXT, "padding": 3},
            "map": {"fieldbackground": [("disabled", _BACKGROUND)], "bordercolor": [("focus", _FOCUS)]},
        },
        "TCombobox": {
            "configure": {"background": _BUTTON, "arrowcolor": _TEXT, "padding": 3},
            "map": {"fieldbackground": [("disabled", _BACKGROUND), ("readonly", _FIELD)],
                    "foreground": [("disabled", _MUTED)], "arrowcolor": [("disabled", _MUTED)],
                    "background": [("disabled", _BACKGROUND), ("active", _HOVER)],
                    "bordercolor": [("focus", _FOCUS)]},
        },
        "Vertical.TScrollbar": {"configure": {"background": _BUTTON, "arrowcolor": _TEXT}},
    })


def _set_title_bar(root: tk.Tk, dark: bool) -> None:
    # Tk exposes the decorated HWND through wm frame. An unsupported DWM leaves the native title bar in place.
    hwnd = wintypes.HWND(int(root.wm_frame(), 16))
    setting = wintypes.BOOL(dark)
    ctypes.windll.dwmapi.DwmSetWindowAttribute(
            hwnd, _DWMWA_USE_IMMERSIVE_DARK_MODE, ctypes.byref(setting), ctypes.sizeof(setting))


class WindowsTheme:
    def __init__(self, root: tk.Tk, log: tk.Text) -> None:
        self.root = root
        self.log = log
        self.style = ttk.Style(root)
        self.native_theme = self.style.theme_use()
        self.dark: bool | None = None
        self.timer: str | None = None
        if sys.platform == "win32":
            _create_dark_theme(self.style)
            root.bind_class("ComboboxListbox", "<Map>", self._style_dropdown, add="+")
            root.bind("<Destroy>", self._cancel_refresh, add="+")
            # Windows 10 keeps the first title bar it paints until the frame changes: set it before the window shows.
            root.withdraw()
            root.update_idletasks()
            self._refresh()
            root.deiconify()

    def _colors(self) -> tuple[str, str, str, str]:
        if self.dark:
            return _FIELD, _TEXT, _SELECT, _TEXT

        return "SystemWindow", "SystemWindowText", "SystemHighlight", "SystemHighlightText"

    def _style_dropdown(self, event: tk.Event) -> None:
        # ttk creates the dropdown as a plain listbox, so it needs the same palette as the log.
        background, foreground, selection, selected_text = self._colors()
        self.root.tk.call(str(event.widget), "configure", "-background", background, "-foreground", foreground,
                          "-selectbackground", selection, "-selectforeground", selected_text)

    def _refresh(self) -> None:
        dark = _windows_prefers_dark()
        if dark != self.dark:
            self.dark = dark
            self.style.theme_use(_DARK_THEME if dark else self.native_theme)
            background, foreground, selection, selected_text = self._colors()
            self.log.configure(background=background, foreground=foreground, insertbackground=foreground,
                               selectbackground=selection, selectforeground=selected_text)
            self.root.configure(background=_BACKGROUND if dark else "SystemButtonFace")
            _set_title_bar(self.root, dark)  # a later switch shows once the window is next activated
        self.timer = self.root.after(2000, self._refresh)

    def _cancel_refresh(self, event: tk.Event) -> None:
        if event.widget is self.root and self.timer is not None:
            self.root.after_cancel(self.timer)
