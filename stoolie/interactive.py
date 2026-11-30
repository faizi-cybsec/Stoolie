"""Interactive walkthrough: step through findings and suppress or ignore each.

The walkthrough never rewrites the user's code. It only appends a suppression
comment to a line, or a path to .stoolieignore — the two mechanisms Stoolie
already honours — so every action is visible and reversible in version control.
"""

from __future__ import annotations

from pathlib import Path

from .models import ScanResult
from .scanner import IGNORE_FILE

# extension -> (comment prefix, comment suffix) for the suppression marker
_PREFIX = ("# ", "")
_SLASHES = ("// ", "")
COMMENT_SYNTAX: dict[str, tuple[str, str]] = {
    **dict.fromkeys(
        (".py", ".pyi", ".sh", ".bash", ".zsh", ".rb", ".pl", ".pm", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".r"),
        _PREFIX,
    ),
    **dict.fromkeys(
        (
            ".js",
            ".jsx",
            ".mjs",
            ".cjs",
            ".ts",
            ".tsx",
            ".java",
            ".c",
            ".h",
            ".cpp",
            ".hpp",
            ".cc",
            ".cs",
            ".go",
            ".rs",
            ".php",
            ".swift",
            ".kt",
            ".kts",
            ".scala",
            ".dart",
            ".groovy",
        ),
        _SLASHES,
    ),
    **dict.fromkeys((".sql", ".lua", ".hs"), ("-- ", "")),
    **dict.fromkeys((".html", ".htm", ".xml", ".svg", ".vue"), ("<!-- ", " -->")),
    **dict.fromkeys((".css", ".scss"), ("/* ", " */")),
}


def comment_syntax_for(path: str | Path) -> tuple[str, str]:
    """Comment (prefix, suffix) for a file, by extension. Defaults to ``#``."""
    return COMMENT_SYNTAX.get(Path(path).suffix.lower(), _PREFIX)


def suppression_comment(path: str | Path, rule_id: str) -> str:
    prefix, suffix = comment_syntax_for(path)
    return f"{prefix}stoolie: ignore[{rule_id}]{suffix}"


def suppress_line(root: Path, rel: str, line_no: int, rule_id: str) -> bool:
    """Append a suppression comment to one line of a scanned file.

    Returns False when the file or line no longer exists, or the line already
    carries a suppression marker. The line's own content is never changed.
    """
    path = root / rel
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    if not 1 <= line_no <= len(lines):
        return False
    line = lines[line_no - 1]
    if "stoolie: ignore" in line.lower():
        return False
    lines[line_no - 1] = f"{line}  {suppression_comment(rel, rule_id)}"
    try:
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    except OSError:
        return False
    return True


def ignore_file(root: Path, rel: str) -> bool:
    """Append a path to the target's .stoolieignore. Returns False if already there."""
    path = root / IGNORE_FILE
    try:
        existing = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
    except OSError:
        existing = ""
    if rel in {ln.strip() for ln in existing.splitlines()}:
        return False
    try:
        with path.open("a", encoding="utf-8") as fh:
            if existing and not existing.endswith("\n"):
                fh.write("\n")
            fh.write(rel + "\n")
    except OSError:
        return False
    return True


def run_interactive(result: ScanResult, root: Path, ask=input, tell=print) -> int:
    """Step through findings one by one. Returns the number of actions taken.

    ``ask``/``tell`` are injectable for testing. Actions: [s]uppress this line,
    [i]gnore this file, [n]ext finding, [q]uit. Nothing else is offered: Stoolie
    does not rewrite other people's code.
    """
    actions = 0
    total = len(result.findings)
    for i, f in enumerate(result.findings, 1):
        tell(f"\n[{i}/{total}] [{f.rule_id}] {f.title} ({f.severity})")
        tell(f"  {f.file}:{f.line}  {f.snippet}")
        tell(f"  Why: {f.explanation}")
        tell(f"  Fix: {f.recommendation}")
        while True:
            try:
                choice = ask("  [s]uppress line  [i]gnore file  [n]ext  [q]uit > ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                tell("")
                return actions
            if choice == "s":
                if suppress_line(root, f.file, f.line, f.rule_id):
                    actions += 1
                    tell(f"  Suppressed: appended a stoolie: ignore[{f.rule_id}] comment.")
                else:
                    tell("  Could not suppress that line (file changed, or already suppressed).")
                break
            if choice == "i":
                if ignore_file(root, f.file):
                    actions += 1
                    tell(f"  Added {f.file} to {IGNORE_FILE}.")
                else:
                    tell("  That file is already in .stoolieignore.")
                break
            if choice == "n":
                break
            if choice == "q":
                return actions
            tell("  Please answer s, i, n or q.")
    return actions
