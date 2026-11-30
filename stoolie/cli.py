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
from .progress import Progress
from .report import TAGLINE, render
from .scanner import MAX_FILE_BYTES, scan
from .theme import resolve_color

GITHUB_RE = re.compile(r"^https://(?:www\.)?github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?$")
DEFAULT_MAX_REPO_MB = 100


def _default_max_repo_mb() -> int:
    raw = os.environ.get("STOOLIE_MAX_REPO_MB")
    if raw is None:
        return DEFAULT_MAX_REPO_MB
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_MAX_REPO_MB
    # A negative value is a mistake; it must not silently disable the limit.
    return value if value >= 0 else DEFAULT_MAX_REPO_MB


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="stoolie", description=f"Stoolie: {TAGLINE}")
    p.add_argument("--version", action="version", version=f"stoolie {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan a local folder or a GitHub repository URL")
    s.add_argument("target", help="folder path, or https://github.com/user/repo")
    s.add_argument("--format", choices=("terminal", "html", "json"), default="terminal")
    s.add_argument("--output", "-o", help="write the report to this file instead of stdout")
    s.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        metavar="SEVERITY",
        help="exit with code 1 if any finding is at or above this severity (critical|high|medium|low)",
    )
    s.add_argument("--no-color", action="store_true", help="disable ANSI colours in terminal output")
    s.add_argument("--ascii", action="store_true", help="draw terminal output with plain ASCII characters only")
    s.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="terminal report: list every finding instead of a few examples per rule",
    )
    s.add_argument(
        "--max-repo-mb",
        type=int,
        default=_default_max_repo_mb(),
        help="max cloned GitHub repository size in MB (0 to disable, default: 100)",
    )
    ig = s.add_mutually_exclusive_group()
    ig.add_argument(
        "--no-ignore",
        dest="use_ignores",
        action="store_false",
        default=None,
        help="disregard .stoolieignore and 'stoolie: ignore' comments (default for GitHub URLs)",
    )
    ig.add_argument(
        "--use-ignore", dest="use_ignores", action="store_true", help="honour them (default for local folders)"
    )
    return p


def _rmtree(path: str) -> None:
    def onerror(func, p, _exc):  # git marks pack files read-only (matters on Windows)
        os.chmod(p, stat.S_IWRITE)
        func(p)

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=onerror)
    else:
        shutil.rmtree(path, onerror=onerror)


class RepoTooLarge(Exception):
    """The files to be checked out exceed the size limit."""


def _git(args: list[str], stdin: bytes | None = None) -> bytes:
    env = {**os.environ, "GIT_LFS_SKIP_SMUDGE": "1", "GIT_TERMINAL_PROMPT": "0"}
    return subprocess.run(["git", *args], input=stdin, env=env, check=True, capture_output=True, timeout=300).stdout


def _clone(url: str, dest: str, max_bytes: int = 0) -> int:
    """Shallow-clone ``url``, leaving files over 1 MB undownloaded.

    The total size is checked before any file is written. Returns the number of
    large files that were left out.
    """
    _git(
        [
            "clone",
            "--depth",
            "1",
            "--quiet",
            "--no-checkout",
            f"--filter=blob:limit={MAX_FILE_BYTES + 1}",
            "--",
            url,
            dest,
        ]
    )
    repo = ["-C", dest]
    listed = _git([*repo, "rev-list", "--objects", "--missing=print", "HEAD"]).splitlines()
    missing = {line[1:] for line in listed if line.startswith(b"?")}

    wanted: list[tuple[bytes, bytes]] = []  # (object id, path)
    omitted = 0
    for entry in _git([*repo, "ls-tree", "-r", "-z", "--full-tree", "HEAD"]).split(b"\0"):
        if not entry:
            continue
        meta, path = entry.split(b"\t", 1)
        _mode, kind, oid = meta.split()
        if kind != b"blob":
            continue  # submodules are not fetched
        if oid in missing:
            omitted += 1
        else:
            wanted.append((oid, path))

    if max_bytes and wanted:
        ids = b"".join(oid + b"\n" for oid, _ in wanted)
        sizes = _git([*repo, "cat-file", "--batch-check=%(objectsize)"], stdin=ids).split()
        if sum(int(n) for n in sizes) > max_bytes:
            raise RepoTooLarge
    if wanted:
        paths = b"".join(path + b"\0" for _, path in wanted)
        _git(
            [
                "--literal-pathspecs",
                *repo,
                "checkout",
                "--quiet",
                "HEAD",
                "--pathspec-from-file=-",
                "--pathspec-file-nul",
            ],
            stdin=paths,
        )
    return omitted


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
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    except (AttributeError, ValueError):
        pass
    args = build_parser().parse_args(argv)
    if args.max_repo_mb < 0:
        print("stoolie: --max-repo-mb must be 0 or greater.", file=sys.stderr)
        return 2

    tmp: str | None = None
    oversized = 0
    progress = Progress()
    try:
        gh = GITHUB_RE.match(args.target)
        if gh:
            tmp = tempfile.mkdtemp(prefix="stoolie-")
            dest = os.path.join(tmp, "repo")
            too_large = f"stoolie: cloned repository exceeds {args.max_repo_mb} MB limit (use --max-repo-mb to adjust)."
            progress.message("Cloning repository...")
            try:
                oversized = _clone(args.target, dest, args.max_repo_mb * 1024 * 1024)
            except RepoTooLarge:
                print(too_large, file=sys.stderr)
                return 2
            except FileNotFoundError:
                print("stoolie: git is not installed; it is needed to scan GitHub URLs.", file=sys.stderr)
                return 2
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                print(f"stoolie: could not clone {args.target} (is the repository public?)", file=sys.stderr)
                return 2
            if args.max_repo_mb > 0 and _dir_size_bytes(Path(dest)) > args.max_repo_mb * 1024 * 1024:
                print(too_large, file=sys.stderr)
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

        use_ignores = not gh if args.use_ignores is None else args.use_ignores
        result = scan(path, name=name, use_ignores=use_ignores, oversized=oversized, progress=progress.files)
    finally:
        progress.close()
        if tmp:
            _rmtree(tmp)

    code, exit_note = 0, None
    if args.fail_on:
        if not result.files_scanned:
            code, exit_note = 2, "exit code 2: no files scanned"
        elif any(SEVERITY_RANK[f.severity] >= SEVERITY_RANK[args.fail_on] for f in result.findings):
            code, exit_note = 1, f"exit code 1: --fail-on {args.fail_on} triggered"
        else:
            exit_note = f"exit code 0: nothing at or above {args.fail_on}"

    to_file = bool(args.output)
    use_color = not to_file and resolve_color(sys.stdout, no_color_flag=args.no_color)
    text = render(
        result, args.format, color=use_color, verbose=args.verbose, ascii_only=args.ascii, exit_note=exit_note
    )
    if to_file:
        try:
            Path(args.output).write_text(text, encoding="utf-8")
        except OSError as exc:
            print(f"stoolie: cannot write {args.output}: {exc}", file=sys.stderr)
            return 2
        score_text = "not scored" if result.score is None else f"{result.score}/100"
        print(f"Report written to {args.output} (Privacy Grade {result.grade}, {score_text})")
    else:
        sys.stdout.write(text)

    if code == 2:
        print("stoolie: no files were scanned, so --fail-on cannot pass.", file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
