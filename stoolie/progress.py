"""A self-erasing progress line on stderr. Never touches stdout, so piped reports stay clean."""

from __future__ import annotations

import os
import sys
import time


class Progress:
    def __init__(self, stream=None, enabled: bool | None = None, interval: float = 0.1) -> None:
        self.stream = stream or sys.stderr
        if enabled is None:
            isatty = getattr(self.stream, "isatty", None)
            enabled = bool(isatty and isatty()) and os.environ.get("TERM") != "dumb"
        self.enabled = enabled
        self.interval = interval
        self._last = 0.0
        self._width = 0

    def _write(self, text: str) -> None:
        pad = " " * max(self._width - len(text), 0)
        self.stream.write("\r" + text + pad)
        self.stream.flush()
        self._width = len(text)

    def message(self, text: str) -> None:
        if self.enabled:
            self._write("  " + text)

    def files(self, n: int) -> None:
        """Throttled: at most one redraw per ``interval`` seconds."""
        now = time.monotonic()
        if self.enabled and now - self._last >= self.interval:
            self._last = now
            self._write(f"  Scanning... {n:,} files")

    def files_detail(self, done: int, total: int, name: str, findings: int) -> None:
        """Richer progress: files done/total, current file, findings so far."""
        now = time.monotonic()
        if self.enabled and now - self._last >= self.interval:
            self._last = now
            shown = name if len(name) <= 42 else "..." + name[-39:]
            self._write(f"  Scanning... {done:,}/{total:,} files · {shown} · {findings:,} findings")

    def close(self) -> None:
        if self.enabled and self._width:
            self.stream.write("\r" + " " * self._width + "\r")
            self.stream.flush()
            self._width = 0
