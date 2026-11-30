"""Per-target score history in ~/.stoolie/history.json.

Local file only, no network. Every function swallows its own errors: history
is a nicety and must never break a scan.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


def history_file() -> Path:
    return Path.home() / ".stoolie" / "history.json"


def _load() -> dict:
    try:
        data = json.loads(history_file().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def get_previous(key: str) -> dict | None:
    """Return the stored entry for ``key`` (score, grade, findings, when), or None."""
    try:
        entry = _load().get(key)
        if isinstance(entry, dict) and isinstance(entry.get("score"), int):
            return entry
    except Exception:
        pass
    return None


def record(key: str, score: int | None, grade: str, findings: int) -> None:
    """Store this scan as the latest entry for ``key``. Never raises."""
    try:
        if score is None:
            return
        data = _load()
        data[key] = {
            "score": score,
            "grade": grade,
            "findings": findings,
            "when": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        path = history_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception:
        pass


def display_date(entry: dict) -> str:
    """Format a stored entry's timestamp as "28 Nov 2026"."""
    try:
        dt = datetime.fromisoformat(str(entry.get("when", "")).replace("Z", "+00:00"))
        return dt.strftime("%d %b %Y")
    except Exception:
        return "an earlier scan"
