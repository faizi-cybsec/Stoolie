"""File walking, skip rules, ignore handling and orchestration."""

from __future__ import annotations

import os
import re
import time
from collections.abc import Callable
from datetime import datetime, timezone
from fnmatch import fnmatch
from pathlib import Path

from .detectors import MAX_LINE, analyze_file
from .inventory import build_inventory, build_third_parties
from .models import SEVERITY_RANK, Finding, ScanResult
from .scoring import compute_score, grade_for

MAX_FILE_BYTES = 1_000_000  # files above 1 MB are skipped
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".eggs",
    ".idea",
    ".vscode",
    "dist",
    "build",
    ".next",
    ".gradle",
    "Pods",
}
LOCKFILES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "pipfile.lock",
    "composer.lock",
    "cargo.lock",
    "gemfile.lock",
    "go.sum",
    "uv.lock",
    "bun.lockb",
    "npm-shrinkwrap.json",
    "packages.lock.json",
    "pubspec.lock",
    "podfile.lock",
}
SKIP_SUFFIXES = (".min.js", ".min.css", ".map")
IGNORE_FILE = ".stoolieignore"
# "stoolie: ignore" or "stoolie: ignore[RULE-A, RULE-B]", only after a comment marker.
SUPPRESS_RE = re.compile(
    r"(?:#|//|/\*|<!--|--|;|^\s*\*)\s*(?i:stoolie:\s*ignore)(?![\w-])(?:\s*\[(?P<rules>[\w\-, ]*)\])?"
)
STRING_RE = re.compile(r""""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`""")
# Skipped by default, but worth telling the user about because they can hold real source.
REPORTED_SKIP_DIRS = {"build", "dist"}
UTF16_BOMS = (b"\xff\xfe", b"\xfe\xff")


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
# extension -> (delimiters of strings that can span lines, line comment marker, has /* */ comments)
_JS = (("`",), "//", True)
_TRIPLE = ('"""', "'''")
MULTILINE_SYNTAX: dict[str, tuple[tuple[str, ...], str, bool]] = {
    **dict.fromkeys((".py", ".pyi"), (_TRIPLE, "#", False)),
    **dict.fromkeys((".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go"), _JS),
    **dict.fromkeys((".kt", ".kts", ".swift", ".dart", ".java"), (_TRIPLE, "//", True)),
}


def blank_multiline_strings(lines: list[str], ext: str) -> list[str]:
    """Remove the contents of strings that span lines, so markers inside them do not count."""
    if ext not in MULTILINE_SYNTAX:
        return lines
    delimiters, line_comment, has_blocks = MULTILINE_SYNTAX[ext]
    out: list[str] = []
    closing = ""  # the delimiter that ends the current string or block comment
    for line in lines:
        kept: list[str] = []
        i = 0
        while i < len(line):
            if closing == "*/":  # block comment text is kept: markers there are real
                end = line.find(closing, i)
                stop = len(line) if end < 0 else end + 2
                kept.append(line[i:stop])
                closing = "" if end >= 0 else closing
                i = stop
            elif closing:  # inside a multi-line string: drop everything up to its end
                if line[i] == "\\":
                    i += 2
                elif line.startswith(closing, i):
                    i += len(closing)
                    closing = ""
                else:
                    i += 1
            elif line.startswith(line_comment, i):
                kept.append(line[i:])
                break
            elif has_blocks and line.startswith("/*", i):
                closing = "*/"
                kept.append("/*")
                i += 2
            elif delimiter := next((d for d in delimiters if line.startswith(d, i)), ""):
                closing = delimiter
                kept.append('""')
                i += len(delimiter)
            elif line[i] in "\"'" and (m := STRING_RE.match(line, i)):
                kept.append(m.group())
                i = m.end()
            else:
                kept.append(line[i])
                i += 1
        out.append("".join(kept))
    return out


def suppressions(lines: list[str], ext: str = "") -> dict[int, set[str] | None]:
    """Map line number to the suppressed rule ids (None means every rule)."""
    found: dict[int, set[str] | None] = {}
    for n, line in enumerate(blank_multiline_strings(lines, ext), 1):
        if "stoolie:" not in line.lower():
            continue
        m = SUPPRESS_RE.search(STRING_RE.sub('""', line))
        if m:
            rules = m.group("rules")
            found[n] = None if rules is None else {r.strip().upper() for r in rules.split(",") if r.strip()}
    return found


def iter_files(root: Path, patterns: list[str], stats: dict[str, int] | None = None):
    """Yield (relative posix path, absolute Path) for every file worth scanning."""
    stats = {} if stats is None else stats
    for dirpath, dirnames, filenames in _walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir
        kept = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS or d.endswith(".egg-info"):
                if d in REPORTED_SKIP_DIRS:
                    stats["default_dirs"] = stats.get("default_dirs", 0) + 1
            elif is_ignored(f"{rel_dir}/{d}".lstrip("/"), patterns, is_dir=True):
                stats["ignored"] = stats.get("ignored", 0) + 1
            else:
                kept.append(d)
        dirnames[:] = kept
        for name in sorted(filenames):
            low = name.lower()
            if name == IGNORE_FILE or low in LOCKFILES or low.endswith(SKIP_SUFFIXES):
                continue
            rel = f"{rel_dir}/{name}".lstrip("/")
            if is_ignored(rel, patterns):
                stats["ignored"] = stats.get("ignored", 0) + 1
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
    if data.startswith(UTF16_BOMS):
        return data.decode("utf-16", errors="replace"), None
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
    if n := skip_reasons.get("long_lines", 0):
        warnings.append(f"{n} line(s) longer than {MAX_LINE} characters were only partly scanned.")
    return warnings


# --------------------------------------------------------------------- scan
def scan(
    path: str | Path,
    name: str | None = None,
    use_ignores: bool = True,
    oversized: int = 0,
    progress: Callable[[int], None] | None = None,
    progress_detail: Callable[[int, int, str, int], None] | None = None,
) -> ScanResult:
    """Scan a folder and return a :class:`ScanResult`. Never executes scanned code.

    ``use_ignores=False`` disregards ``.stoolieignore`` and inline suppression comments.
    ``oversized`` counts large files the caller already left out (e.g. not downloaded).
    ``progress`` is called with the running count of files scanned.
    ``progress_detail`` is called with (files done, files total, current file,
    findings so far) for richer progress displays.
    """
    started = time.perf_counter()
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    root = Path(path).resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {path}")

    patterns = load_ignore_patterns(root) if use_ignores else []
    findings: list[Finding] = []
    records: list[dict] = []
    files_scanned = 0
    files_skipped = 0
    skip_reasons: dict[str, int] = {}
    if oversized:
        files_skipped = skip_reasons["oversized"] = oversized
    stats: dict[str, int] = {}
    suppressed_count = 0

    todo = list(iter_files(root, patterns, stats))
    for rel, abs_path in todo:
        text, reason = _read_text_with_reason(abs_path, root=root)
        if text is None:
            files_skipped += 1
            if reason:
                skip_reasons[reason] = skip_reasons.get(reason, 0) + 1
            continue
        files_scanned += 1
        if progress:
            progress(files_scanned)
        if progress_detail:
            progress_detail(files_scanned, len(todo), rel, len(findings))
        file_findings, file_records = analyze_file(rel, text)
        if long := sum(1 for ln in text.splitlines() if len(ln) > MAX_LINE):
            skip_reasons["long_lines"] = skip_reasons.get("long_lines", 0) + long
        if use_ignores and "stoolie:" in text.lower():
            marks = suppressions(text.splitlines(), abs_path.suffix.lower())
            kept = [
                f
                for f in file_findings
                if not (f.line in marks and ((rules := marks[f.line]) is None or f.rule_id in rules))
            ]
            suppressed_count += len(file_findings) - len(kept)
            file_findings = kept
            # A third-party reference is hidden only when the whole line is suppressed.
            file_records = [r for r in file_records if not (r["line"] in marks and marks[r["line"]] is None)]
        findings += file_findings
        records += file_records

    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line, f.rule_id))
    score = compute_score(findings) if files_scanned else None
    scan_complete = files_scanned > 0 and not any(
        skip_reasons.get(k, 0) > 0 for k in ("oversized", "unreadable", "symlink_outside_root", "long_lines")
    )
    warnings = _build_skip_warnings(skip_reasons)
    if not files_scanned:
        warnings.insert(0, "No files were scanned, so no grade was given.")
    if n := stats.get("ignored", 0):
        warnings.append(f"{n} file(s) or folder(s) excluded by .stoolieignore.")
    if suppressed_count:
        warnings.append(f"{suppressed_count} finding(s) hidden by 'stoolie: ignore' comments.")
    if n := stats.get("default_dirs", 0):
        warnings.append(f"{n} build/dist folder(s) skipped by default.")
    return ScanResult(
        target=name or root.name,
        files_scanned=files_scanned,
        duration=time.perf_counter() - started,
        started_at=started_at,
        findings=findings,
        third_parties=build_third_parties(records),
        inventory=build_inventory(findings),
        score=score,
        grade="N/A" if score is None else grade_for(score),
        files_skipped=files_skipped,
        skip_reasons=skip_reasons,
        scan_warnings=warnings,
        scan_complete=scan_complete,
        files_ignored=stats.get("ignored", 0),
        findings_suppressed=suppressed_count,
    )
