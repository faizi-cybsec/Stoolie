"""Command-line interface: ``stoolie scan <path|github-url>``."""
from __future__ import annotations

import argparse
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from . import __version__
from .models import SEVERITIES, SEVERITY_RANK
from .report import TAGLINE, render
from .scanner import scan

GITHUB_RE = re.compile(r"^https://(?:www\.)?github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?$")
DEFAULT_MAX_REPO_MB = 100


def _default_max_repo_mb() -> int:
    raw = os.environ.get("STOOLIE_MAX_REPO_MB")
    if raw is None:
        return DEFAULT_MAX_REPO_MB
    try:
        return max(0, int(raw))
    except ValueError:
        return DEFAULT_MAX_REPO_MB


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="stoolie", description=f"Stoolie: {TAGLINE}")
    p.add_argument("--version", action="version", version=f"stoolie {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan a local folder or a GitHub repository URL")
    s.add_argument("target", help="folder path, or https://github.com/user/repo")
    s.add_argument("--format", choices=("terminal", "html", "json"), default="terminal")
    s.add_argument("--output", "-o", help="write the report to this file instead of stdout")
    s.add_argument("--fail-on", choices=SEVERITIES, metavar="SEVERITY",
                   help="exit with code 1 if any finding is at or above this severity (critical|high|medium|low)")
    s.add_argument("--no-color", action="store_true", help="disable ANSI colours in terminal output")
    s.add_argument("--max-repo-mb", type=int, default=_default_max_repo_mb(),
                   help="max cloned GitHub repository size in MB (0 to disable, default: 100)")
    return p


def _rmtree(path: str) -> None:
    def onerror(func, p, _exc):  # git marks pack files read-only (matters on Windows)
        os.chmod(p, stat.S_IWRITE)
        func(p)
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=onerror)
    else:
        shutil.rmtree(path, onerror=onerror)


def _clone(url: str, dest: str) -> None:
    subprocess.run(
        ["git", "clone", "--depth", "1", "--quiet", "--filter=blob:limit=1m", "--", url, dest],
        check=True, capture_output=True, timeout=300,
    )


def _dir_size_bytes(path: Path) -> int:
    total = 0
    for p in path.rglob("*"):
        try:
            if p.is_file() and not p.is_symlink():
                total += p.stat().st_size
        except OSError:
            pass
    return total


def main(argv: list[str] | None = None) -> int:
    try:  # unicode-safe output on Windows consoles
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass
    args = build_parser().parse_args(argv)
    if args.max_repo_mb < 0:
        print("stoolie: --max-repo-mb must be 0 or greater.", file=sys.stderr)
        return 2

    tmp: str | None = None
    try:
        gh = GITHUB_RE.match(args.target)
        if gh:
            tmp = tempfile.mkdtemp(prefix="stoolie-")
            dest = os.path.join(tmp, "repo")
            try:
                _clone(args.target, dest)
            except FileNotFoundError:
                print("stoolie: git is not installed; it is needed to scan GitHub URLs.", file=sys.stderr)
                return 2
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                print(f"stoolie: could not clone {args.target} (is the repository public?)", file=sys.stderr)
                return 2
            if args.max_repo_mb > 0 and _dir_size_bytes(Path(dest)) > args.max_repo_mb * 1024 * 1024:
                print(
                    f"stoolie: cloned repository exceeds {args.max_repo_mb} MB limit "
                    "(use --max-repo-mb to adjust).",
                    file=sys.stderr,
                )
                return 2
            path, name = dest, f"{gh.group(1)}/{gh.group(2)}"
        else:
            if args.target.startswith(("http://", "https://", "git@")):
                print("stoolie: only https://github.com/user/repo URLs are supported.", file=sys.stderr)
                return 2
            path, name = args.target, None
            if not Path(path).is_dir():
                print(f"stoolie: not a folder: {path}", file=sys.stderr)
                return 2

        result = scan(path, name=name)
    finally:
        if tmp:
            _rmtree(tmp)

    to_file = bool(args.output)
    use_color = (not args.no_color and not to_file and sys.stdout.isatty()
                 and not os.environ.get("NO_COLOR"))
    text = render(result, args.format, color=use_color)
    if to_file:
        try:
            Path(args.output).write_text(text, encoding="utf-8")
        except OSError as exc:
            print(f"stoolie: cannot write {args.output}: {exc}", file=sys.stderr)
            return 2
        print(f"Report written to {args.output} (Privacy Grade {result.grade}, {result.score}/100)")
    else:
        sys.stdout.write(text)

    if args.fail_on:
        threshold = SEVERITY_RANK[args.fail_on]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in result.findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
