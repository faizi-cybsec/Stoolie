"""File walking, skip rules, ignore handling and orchestration."""
from __future__ import annotations

import os
import re
import time
from datetime import datetime, timezone
from fnmatch import fnmatch
from pathlib import Path

from .detectors import analyze_file
from .inventory import build_inventory, build_third_parties
from .models import SEVERITY_RANK, Finding, ScanResult
from .scoring import compute_score, grade_for

MAX_FILE_BYTES = 1_000_000  # files above 1 MB are skipped
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "__pycache__", ".tox",
    ".mypy_cache", ".pytest_cache", ".eggs", ".idea", ".vscode", "dist", "build", ".next",
    ".gradle", "Pods",
}
LOCKFILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock",
    "composer.lock", "cargo.lock", "gemfile.lock", "go.sum", "uv.lock", "bun.lockb",
    "npm-shrinkwrap.json", "packages.lock.json", "pubspec.lock", "podfile.lock",
}
SKIP_SUFFIXES = (".min.js", ".min.css", ".map")
IGNORE_FILE = ".stoolieignore"
SUPPRESS_RE = re.compile(r"stoolie:\s*ignore", re.I)


# ------------------------------------------------------------------- ignores
def load_ignore_patterns(root: Path) -> list[str]:
    """Read .stoolieignore: one glob per line, ``#`` starts a comment."""
    path = root / IGNORE_FILE
    if not path.is_file():
        return []
    patterns = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            patterns.append(line)
    return patterns


def is_ignored(rel: str, patterns: list[str], is_dir: bool = False) -> bool:
    """Match a posix relative path against .stoolieignore globs.

    * ``name`` or ``*.log``  matches any file or folder with that name, at any depth
    * ``dir/``               matches only directories
    * ``docs/old/*``         (contains a slash) is anchored at the scan root
    """
    parts = rel.split("/")
    for raw in patterns:
        dir_only = raw.endswith("/")
        pat = raw.strip("/")
        if not pat:
            continue
        if "/" in pat:
            if fnmatch(rel, pat) or fnmatch(rel, pat + "/*"):
                if not dir_only or is_dir or rel.startswith(pat + "/"):
                    return True
        else:
            candidates = parts if is_dir else (parts[:-1] if dir_only else parts)
            if any(fnmatch(p, pat) for p in candidates):
                return True
    return False


# ------------------------------------------------------------------ walking
def iter_files(root: Path, patterns: list[str]):
    """Yield (relative posix path, absolute Path) for every file worth scanning."""
    for dirpath, dirnames, filenames in _walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS
            and not d.endswith(".egg-info")
            and not is_ignored(f"{rel_dir}/{d}".lstrip("/"), patterns, is_dir=True)
        )
        for name in sorted(filenames):
            low = name.lower()
            if name == IGNORE_FILE or low in LOCKFILES or low.endswith(SKIP_SUFFIXES):
                continue
            rel = f"{rel_dir}/{name}".lstrip("/")
            if is_ignored(rel, patterns):
                continue
            yield rel, Path(dirpath) / name


def _walk(root: Path):
    return os.walk(root)


def read_text_file(path: Path) -> str | None:
    """Return file text, or None for binary, oversized or unreadable files."""
    text, _ = _read_text_with_reason(path)
    return text


def _read_text_with_reason(path: Path, root: Path | None = None) -> tuple[str | None, str | None]:
    """Return ``(text, None)`` or ``(None, skip_reason)`` with symlink containment check."""
    if root is not None:
        try:
            resolved = path.resolve()
        except OSError:
            return None, "unreadable"
        if not resolved.is_relative_to(root):
            return None, "symlink_outside_root"
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None, "oversized"
        data = path.read_bytes()
    except OSError:
        return None, "unreadable"
    if b"\x00" in data[:8192]:
        return None, "binary"
    return data.decode("utf-8", errors="replace"), None


def _build_skip_warnings(skip_reasons: dict[str, int]) -> list[str]:
    warnings: list[str] = []
    if n := skip_reasons.get("oversized", 0):
        warnings.append(f"{n} file(s) skipped because they exceed {MAX_FILE_BYTES // 1_000_000} MB.")
    if n := skip_reasons.get("unreadable", 0):
        warnings.append(f"{n} file(s) could not be read.")
    if n := skip_reasons.get("symlink_outside_root", 0):
        warnings.append(f"{n} symlink(s) skipped because targets resolve outside the scan root.")
    if n := skip_reasons.get("binary", 0):
        warnings.append(f"{n} binary file(s) skipped.")
    return warnings


# --------------------------------------------------------------------- scan
def scan(path: str | Path, name: str | None = None) -> ScanResult:
    """Scan a folder and return a :class:`ScanResult`. Never executes scanned code."""
    started = time.perf_counter()
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    root = Path(path).resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {path}")

    patterns = load_ignore_patterns(root)
    findings: list[Finding] = []
    records: list[dict] = []
    files_scanned = 0
    files_skipped = 0
    skip_reasons: dict[str, int] = {}

    for rel, abs_path in iter_files(root, patterns):
        text, reason = _read_text_with_reason(abs_path, root=root)
        if text is None:
            files_skipped += 1
            if reason:
                skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
            continue
        files_scanned += 1
        file_findings, file_records = analyze_file(rel, text)
        if "stoolie:" in text.lower():
            suppressed = {i for i, ln in enumerate(text.splitlines(), 1) if SUPPRESS_RE.search(ln)}
            file_findings = [f for f in file_findings if f.line not in suppressed]
            file_records = [r for r in file_records if r["line"] not in suppressed]
        findings += file_findings
        records += file_records

    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule_id))
    score = compute_score(findings)
    scan_complete = not any(
        skip_reasons.get(k, 0) > 0 for k in ("oversized", "unreadable", "symlink_outside_root")
    )
    return ScanResult(
        target=name or root.name,
        files_scanned=files_scanned,
        duration=time.perf_counter() - started,
        started_at=started_at,
        findings=findings,
        third_parties=build_third_parties(records),
        inventory=build_inventory(findings),
        score=score,
        grade=grade_for(score),
        files_skipped=files_skipped,
        skip_reasons=skip_reasons,
        scan_warnings=_build_skip_warnings(skip_reasons),
        scan_complete=scan_complete,
    )
