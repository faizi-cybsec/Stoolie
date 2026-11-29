"""Single source of truth for Stoolie's look.

Semantic tokens map to an ANSI code (terminal) and a hex value (HTML), so the
two renderers cannot drift apart. Stdlib only.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping

# token -> (ANSI SGR code, hex colour or None)
TOKENS: dict[str, tuple[str, str | None]] = {
    "critical": ("1;91", "#ff5c5c"),
    "high": ("31", "#f0883e"),
    "medium": ("33", "#d29922"),
    "low": ("36", "#58a6ff"),
    "ok": ("32", "#3fb950"),
    "dim": ("2", "#8b949e"),
    "bold": ("1", None),
}

GRADE_TOKEN = {"A": "ok", "B": "ok", "C": "medium", "D": "high", "F": "critical", "N/A": "dim"}


def paint(text: str, token: str, color: bool) -> str:
    """Wrap text in the token's ANSI code when colour is on."""
    if not color or not text:
        return text
    return f"\033[{TOKENS[token][0]}m{text}\033[0m"


def css_vars() -> str:
    """CSS custom properties for the HTML report (used in phase 3)."""
    return ";".join(f"--{k}:{hx}" for k, (_, hx) in TOKENS.items() if hx)


def enable_windows_ansi(std_handle: int = -11) -> bool:
    """Turn on VT processing for legacy Windows consoles. -11=stdout, -12=stderr."""
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(std_handle)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


def resolve_color(stream=None, no_color_flag: bool = False, environ: Mapping[str, str] | None = None) -> bool:
    """Precedence: --no-color > NO_COLOR > FORCE_COLOR > TERM=dumb > isatty."""
    env = os.environ if environ is None else environ
    stream = stream or sys.stdout
    if no_color_flag:
        return False
    if env.get("NO_COLOR"):
        return False
    if env.get("FORCE_COLOR", "") not in ("", "0"):
        return True
    if env.get("TERM") == "dumb":
        return False
    isatty = getattr(stream, "isatty", None)
    if not (isatty and isatty()):
        return False
    return enable_windows_ansi(-12 if stream is sys.stderr else -11)


def supports_unicode(stream=None) -> bool:
    """True if the stream's encoding can represent the box/block glyphs."""
    stream = stream or sys.stdout
    enc = getattr(stream, "encoding", None) or "ascii"
    try:
        "╭─╮│╰╯█▓▒░●×…✓├└".encode(enc)
        return True
    except (UnicodeEncodeError, LookupError):
        return False
