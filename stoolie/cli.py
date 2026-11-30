"""Command-line interface: ``stoolie scan``, ``stoolie explain``, ``stoolie diff``, ``stoolie badge``."""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from . import __version__
from .badge import badge_snippet, badge_svg
from .compare import render_diff
from .history import display_date, get_previous
from .history import record as record_history
from .interactive import run_interactive
from .models import SEVERITIES, SEVERITY_RANK
from .progress import Progress
from .report import TAGLINE, render
from .rules import all_rule_ids, rule_info
from .scanner import MAX_FILE_BYTES, scan
from .theme import resolve_color

GITHUB_RE = re.compile(r"^https://(?:www\.)?github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?$")
DEFAULT_MAX_REPO_MB = 100
BASELINE_DEFAULT = ".stoolie-baseline.json"
MACHINE_FORMATS = ("json", "sarif")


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
    s.add_argument(
        "--format",
        choices=("terminal", "html", "json", "markdown", "sarif"),
        default="terminal",
    )
    s.add_argument("--output", "-o", help="write the report to this file instead of stdout")
    s.add_argument(
        "--report",
        nargs="?",
        const="stoolie-report.html",
        metavar="FILE",
        help="also write a shareable HTML report to FILE (default: stoolie-report.html)",
    )
    s.add_argument(
        "--no-banner",
        action="store_true",
        help="skip the startup banner and module initialisation animation",
    )
    s.add_argument(
        "--open",
        action="store_true",
        help="open the HTML report in your browser after scanning (writes one first if needed)",
    )
    s.add_argument(
        "--summary",
        action="store_true",
        help="print only the summary: grade, verdict, counts, top actions, path to the next grade",
    )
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
    s.add_argument(
        "--baseline",
        metavar="FILE",
        help="compare findings against a saved baseline: findings not in it are marked NEW",
    )
    s.add_argument(
        "--save-baseline",
        nargs="?",
        const=BASELINE_DEFAULT,
        metavar="FILE",
        help=f"save this scan's finding fingerprints as a baseline (default: {BASELINE_DEFAULT})",
    )
    s.add_argument(
        "--new-only",
        action="store_true",
        help="with --baseline: show only new findings in the report (the grade still covers everything)",
    )
    s.add_argument(
        "--no-history",
        action="store_true",
        help="do not read or record the per-target score history (~/.stoolie/history.json)",
    )
    s.add_argument(
        "--badge-out",
        metavar="FILE",
        help="also write a README grade badge (SVG) to FILE",
    )
    s.add_argument(
        "--interactive",
        action="store_true",
        help="after the report, step through findings and suppress or ignore each (local folders, TTY only)",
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
    ex = sub.add_parser("explain", help="explain a detection rule: what it catches, an example, how to fix it")
    ex.add_argument("rule", nargs="?", help="rule id, e.g. PII-CARD (omit to list every rule)")
    df = sub.add_parser("diff", help="compare two JSON reports: score delta, new and resolved findings")
    df.add_argument("old", help="the earlier report (JSON)")
    df.add_argument("new", help="the later report (JSON)")
    bg = sub.add_parser("badge", help="scan a folder and print a README grade-badge snippet (static SVG)")
    bg.add_argument("target", nargs="?", default=".", help="folder to scan (default: current folder)")
    bg.add_argument("--output", "-o", default="stoolie-badge.svg", help="where to write the badge SVG")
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


# -------------------------------------------------------------------- baseline
def _load_baseline(path: str) -> set[str] | None:
    """Load a baseline fingerprint set, or None (after printing the problem)."""
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        fps = doc["fingerprints"]
        if not isinstance(fps, list):
            raise ValueError("fingerprints is not a list")
        return {str(x) for x in fps}
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"stoolie: cannot read baseline {path}: {exc}", file=sys.stderr)
        return None


def _save_baseline(path: str, result, target_key: str) -> bool:
    doc = {
        "tool": "stoolie",
        "version": __version__,
        "target": result.target,
        "target_key": target_key,
        "saved_at": result.started_at,
        "fingerprints": sorted({f.fingerprint for f in result.findings if f.fingerprint}),
    }
    try:
        Path(path).write_text(json.dumps(doc, indent=2), encoding="utf-8")
    except OSError as exc:
        print(f"stoolie: cannot write baseline {path}: {exc}", file=sys.stderr)
        return False
    print(f"Baseline written to {path} ({len(doc['fingerprints'])} findings)")
    return True


# ------------------------------------------------------------------------ scan
def _cmd_scan(args) -> int:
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
            target_key, local_root = args.target, None
        else:
            if args.target.startswith(("http://", "https://", "git@")):
                print("stoolie: only https://github.com/user/repo URLs are supported.", file=sys.stderr)
                return 2
            path, name = args.target, None
            if not Path(path).is_dir():
                print(f"stoolie: not a folder: {path}", file=sys.stderr)
                return 2
            target_key, local_root = str(Path(path).resolve()), Path(path).resolve()

        use_ignores = not gh if args.use_ignores is None else args.use_ignores
        if (
            args.format == "terminal"
            and not args.summary
            and not args.output
            and not args.no_banner
            and sys.stdout.isatty()
        ):
            from datetime import datetime, timezone

            from .terminal import play_boot

            progress.close()  # erase any status line (e.g. "Cloning repository...")
            # so the banner starts on a clean line; close() is idempotent

            play_boot(
                sys.stdout,
                color=resolve_color(sys.stdout, no_color_flag=args.no_color),
                ascii_only=args.ascii,
                now_iso=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            )
        result = scan(
            path,
            name=name,
            use_ignores=use_ignores,
            oversized=oversized,
            progress=progress.files,
            progress_detail=progress.files_detail,
        )
    finally:
        progress.close()
        if tmp:
            _rmtree(tmp)

    # Score history: show the delta against the previous scan of this target.
    if not args.no_history:
        prev = get_previous(target_key)
        if prev is not None:
            result.prev_score = prev["score"]
            result.prev_grade = prev.get("grade")
            result.prev_when = display_date(prev)

    # Baseline: mark findings that are not in the saved fingerprint set as NEW.
    if args.baseline:
        baseline_fps = _load_baseline(args.baseline)
        if baseline_fps is None:
            return 2
        for f in result.findings:
            f.is_new = f.fingerprint not in baseline_fps
        result.baseline_active = True
    if args.new_only and not result.baseline_active:
        print("stoolie: --new-only needs --baseline; showing everything.", file=sys.stderr)

    code, exit_note = 0, None
    if args.fail_on:
        pool = [f for f in result.findings if f.is_new] if result.baseline_active else result.findings
        if not result.files_scanned:
            code, exit_note = 2, "exit code 2: no files scanned"
        elif any(SEVERITY_RANK[f.severity] >= SEVERITY_RANK[args.fail_on] for f in pool):
            code, exit_note = 1, f"exit code 1: --fail-on {args.fail_on} triggered"
        else:
            exit_note = f"exit code 0: nothing at or above {args.fail_on}"

    if args.save_baseline and not _save_baseline(args.save_baseline, result, target_key):
        return 2

    render_result = result
    if args.new_only and result.baseline_active:
        new_findings = [f for f in result.findings if f.is_new]
        note = (
            f"--new-only: showing {len(new_findings)} new finding(s); "
            f"{len(result.findings) - len(new_findings)} known finding(s) hidden."
        )
        render_result = dataclasses.replace(result, findings=new_findings, scan_warnings=[*result.scan_warnings, note])

    to_file = bool(args.output)
    use_color = not to_file and resolve_color(sys.stdout, no_color_flag=args.no_color)
    text = render(
        render_result,
        args.format,
        color=use_color,
        verbose=args.verbose,
        ascii_only=args.ascii,
        exit_note=exit_note,
        target_arg=args.target,
        summary=args.summary,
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

    note_stream = sys.stderr if not to_file and args.format in MACHINE_FORMATS else sys.stdout
    if args.report:
        try:
            Path(args.report).write_text(render(render_result, "html"), encoding="utf-8")
        except OSError as exc:
            print(f"stoolie: cannot write {args.report}: {exc}", file=sys.stderr)
            return 2
        # Keep stdout clean when the main output was machine-readable data.
        print(f"HTML report written to {args.report}", file=note_stream)

    if args.badge_out:
        if result.score is None:
            print("stoolie: nothing was scanned, so no badge was written.", file=sys.stderr)
        else:
            try:
                Path(args.badge_out).write_text(badge_svg(result.grade, result.score), encoding="utf-8")
            except OSError as exc:
                print(f"stoolie: cannot write {args.badge_out}: {exc}", file=sys.stderr)
                return 2
            print(f"Badge written to {args.badge_out}", file=note_stream)

    if not args.no_history:
        record_history(target_key, result.score, result.grade, len(result.findings))

    if args.interactive:
        if local_root is None or not sys.stdin.isatty():
            print(
                "stoolie: --interactive needs a local folder and an interactive terminal; skipped.",
                file=sys.stderr,
            )
        else:
            taken = run_interactive(result, local_root)
            print(f"Interactive session over: {taken} action(s) taken. Re-run the scan to see the updated score.")

    if args.open:
        html_file = None
        if args.output and args.format == "html":
            html_file = args.output
        elif args.report:
            html_file = args.report
        else:
            html_file = "stoolie-report.html"
            try:
                Path(html_file).write_text(render(render_result, "html"), encoding="utf-8")
            except OSError as exc:
                print(f"stoolie: cannot write {html_file}: {exc}", file=sys.stderr)
                return 2
            print(f"HTML report written to {html_file}", file=note_stream)
        import webbrowser

        try:
            opened = webbrowser.open(Path(html_file).resolve().as_uri())
        except Exception:  # no browser available (headless box, CI) - the file is still written
            opened = False
        if not opened:
            print(f"Open {html_file} in your browser to see the report.", file=note_stream)

    if code == 2:
        print("stoolie: no files were scanned, so --fail-on cannot pass.", file=sys.stderr)
    return code


# --------------------------------------------------------------------- explain
def _cmd_explain(args) -> int:
    if not args.rule:
        print("Every rule Stoolie can report. Run: stoolie explain <RULE-ID>\n")
        for rid in all_rule_ids():
            info = rule_info(rid)
            if info:
                print(f"{rid:<24} {info.title} ({info.category})")
        return 0
    info = rule_info(args.rule)
    if info is None:
        print(f"stoolie: unknown rule id: {args.rule}", file=sys.stderr)
        print("Run 'stoolie explain' to list every rule id.", file=sys.stderr)
        return 2
    out = [
        f"{info.rule_id} — {info.title} ({info.category})",
        "",
        f"Risk: {info.risk}",
        "",
        "Bad example:",
        f"  {info.bad}",
        "",
        "Good example:",
        f"  {info.good}",
        "",
        f"Fix: {info.fix}",
    ]
    print("\n".join(out))
    return 0


# ------------------------------------------------------------------------ diff
def _load_report(path: str) -> dict | None:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
            raise ValueError("not a Stoolie JSON report (no findings list)")
        return doc
    except (OSError, ValueError) as exc:
        print(f"stoolie: cannot read report {path}: {exc}", file=sys.stderr)
        return None


def _cmd_diff(args) -> int:
    old = _load_report(args.old)
    new = _load_report(args.new)
    if old is None or new is None:
        return 2
    sys.stdout.write(render_diff(old, new))
    return 0


# ----------------------------------------------------------------------- badge
def _cmd_badge(args) -> int:
    if not Path(args.target).is_dir():
        print(f"stoolie: not a folder: {args.target}", file=sys.stderr)
        return 2
    result = scan(args.target)
    if result.score is None:
        print("stoolie: nothing was scanned, so no badge was written.", file=sys.stderr)
        return 2
    try:
        Path(args.output).write_text(badge_svg(result.grade, result.score), encoding="utf-8")
    except OSError as exc:
        print(f"stoolie: cannot write {args.output}: {exc}", file=sys.stderr)
        return 2
    print(f"Badge written to {args.output} (Privacy Grade {result.grade}, {result.score}/100)")
    print("\nAdd this to your README:\n")
    print(badge_snippet(Path(args.output).name), end="")
    return 0


def main(argv: list[str] | None = None) -> int:
    try:  # unicode-safe output on Windows consoles
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    except (AttributeError, ValueError):
        pass
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "explain":
        return _cmd_explain(args)
    if args.command == "diff":
        return _cmd_diff(args)
    if args.command == "badge":
        return _cmd_badge(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
