"""Terminal renderer: boxed header, grade panel, severity bar, findings grouped by rule."""

from __future__ import annotations

import os
import re
import shutil
import sys
import textwrap
import time
from collections import Counter
from typing import Any
from urllib.request import pathname2url

from . import __version__
from .models import SEVERITIES, Finding, ScanResult, strip_control
from .report import TAGLINE
from .summary import (
    by_rule,
    classify_third_party,
    format_local_time,
    group_titles,
    path_to_next_grade,
    severity_counts,
    top_actions,
    verdict,
)
from .theme import GRADE_TOKEN, paint

EXAMPLES = 3  # example lines per rule when not --verbose
MAX_FILES = 5  # per-file breakdown rows per rule
LOC_MAX = 40  # width of the location column in the snippet gutter
MASK_RE = re.compile(r"\*+(?:[.\-:@/]\*+)*")  # the redacted value inside a snippet

UNICODE: dict[str, Any] = dict(
    h="─",
    v="│",
    tl="╭",
    tr="╮",
    bl="╰",
    br="╯",
    dot="●",
    full="█",
    empty="░",
    ell="…",
    times="×",
    ok="✓",
    tee="├",
    end="└",
    sep="·",
    seg={"critical": "█", "high": "▓", "medium": "▒", "low": "░"},
)
ASCII: dict[str, Any] = dict(
    h="-",
    v="|",
    tl="+",
    tr="+",
    bl="+",
    br="+",
    dot="*",
    full="#",
    empty=".",
    ell="...",
    times="x",
    ok="OK",
    tee="|-",
    end="`-",
    sep="|",
    seg={"critical": "#", "high": "=", "medium": "-", "low": "."},
)


# ---------------------------------------------------------------------- boot screen
# Startup screen in the classic boot-sequence style: banner, status panel,
# module list, animated initialisation bars. Shown only on a real terminal
# (see cli.py); piped or file output never sees it.
BANNER_ART = r"""
 ____   _____   ___    ___   _      ___  _____
/ ___| |_   _| / _ \  / _ \ | |    |_ _|| ____|
\___ \   | |  | | | || | | || |     | | |  _|
 ___) |  | |  | |_| || |_| || |___  | | | |___
|____/   |_|   \___/  \___/ |_____||___||_____|
"""

BOOT_MODULES = (
    "PII Detectors",
    "Tracker Signatures",
    "Data-Flow Mapper",
    "Collection Points",
    "Log Scanner",
    "Scoring Engine",
)


def _boot_bar(pct: int, ascii_only: bool) -> str:
    fill = "#" if ascii_only else "\u2593"
    filled = round(pct / 100 * 20)
    return "[ " + fill * filled + " " * (20 - filled) + " ]"


def _boot_head(color: bool, ascii_only: bool, now_iso: str, w: int) -> list[str]:
    c = lambda text, tok: paint(text, tok, color)  # noqa: E731
    rule = "=" * w
    out = [c(BANNER_ART.strip("\n"), "low")]
    out.append("")
    out.append(c("       -- Privacy Scanner for Code Repositories --", "medium"))
    out.append("")
    out.append(rule)
    out.append("")
    out.append(f"  {'Project':<22}: Stoolie v{__version__}")
    out.append("")
    out.append(f"  {'System Status':<22}: " + c("[ONLINE]", "ok"))
    out.append("")
    out.append(f"  {'Mode':<22}: Repository Scan")
    out.append("")
    if now_iso:
        out.append(f"  {'Current Time':<22}: {format_local_time(now_iso)}")
        out.append("")
    out.append(rule)
    out.append(c("[" + "SYSTEM MODULES".center(w - 2) + "]", "low"))
    out.append(rule)
    out.append("")
    for m in BOOT_MODULES:
        out.append("  " + c("[OK]", "ok") + "      " + m)
        out.append("")
    out.append(rule)
    out.append(c("INITIALIZING STOOLIE".center(w), "medium"))
    out.append(rule)
    out.append("")
    return out


def boot_text(
    color: bool = False, ascii_only: bool = False, now_iso: str = "", width: int | None = None
) -> str:
    """The boot screen as static text, every bar at 100%."""
    w = _width(width)
    out = _boot_head(color, ascii_only, now_iso, w)
    for m in BOOT_MODULES:
        out.append(f"  {m:<28} {_boot_bar(100, ascii_only)} 100%  " + paint("[OK]", "ok", color))
        out.append("")
    out.append("All modules initialized successfully. " + paint("[OK]", "ok", color))
    return "\n".join(out) + "\n"


def play_boot(
    out=None,
    color: bool = False,
    ascii_only: bool = False,
    now_iso: str = "",
    width: int | None = None,
    sleep=time.sleep,
) -> None:
    """Animated boot screen: the head prints, then each module bar counts up."""
    out = out or sys.stdout
    w = _width(width)
    for line in _boot_head(color, ascii_only, now_iso, w):
        out.write(line + "\n")
    for m in BOOT_MODULES:
        for pct in (0, 30, 55, 80, 100):
            out.write(f"\r  {m:<28} {_boot_bar(pct, ascii_only)} {pct:>3}%")
            out.flush()
            if pct < 100:
                sleep(0.03)
        out.write("  " + paint("[OK]", "ok", color) + "\n\n")
    out.write("All modules initialized successfully. " + paint("[OK]", "ok", color) + "\n\n")
    out.flush()


def _width(width: int | None) -> int:
    if width:
        return width
    cols = shutil.get_terminal_size((80, 24)).columns if sys.stdout.isatty() else 80
    return max(70, min(cols, 100))


def stacked_cells(counts: dict[str, int], width: int) -> dict[str, int]:
    """Cells per severity; every non-zero severity gets at least one cell."""
    present = [s for s in SEVERITIES if counts[s]]
    if not present:
        return {}
    width = max(width, len(present))
    total = sum(counts[s] for s in present)
    spare = width - len(present)
    quotas = {s: counts[s] / total * spare for s in present}
    cells = {s: 1 + int(quotas[s]) for s in present}
    left = width - sum(cells.values())
    for s in sorted(present, key=lambda s: quotas[s] - int(quotas[s]), reverse=True)[:left]:
        cells[s] += 1
    return cells


def _one_line(text: str, limit: int, ell: str = "…") -> str:
    text = " ".join(strip_control(text).split())
    return text if len(text) <= limit else text[: max(limit - len(ell), 1)] + ell


def _pick_examples(items: list[Finding], verbose: bool) -> tuple[list[Finding], int]:
    """Distinct (file, line) examples, plus how many findings they account for."""
    seen: set[tuple[str, int]] = set()
    picked: list[Finding] = []
    for f in items:
        key = (f.file, f.line)
        if key in seen:
            continue
        if not verbose and len(picked) >= EXAMPLES:
            break
        seen.add(key)
        picked.append(f)
    return picked, sum(1 for f in items if (f.file, f.line) in seen)


def render_terminal(
    r: ScanResult,
    color: bool = False,
    verbose: bool = False,
    ascii_only: bool = False,
    width: int | None = None,
    exit_note: str | None = None,
    target_arg: str | None = None,
) -> str:
    g = ASCII if ascii_only else UNICODE
    w = _width(width)
    sep = f" {g['sep']} "

    def c(text: str, token: str) -> str:
        return paint(text, token, color)

    # A distinct glyph per severity, with or without colour, so the stacked bar
    # never depends on colour alone.
    seg = g["seg"]

    def marker(s: str) -> str:
        return c(g["dot"], s) if color else seg[s]

    out: list[str] = []

    # ---- header: boot-screen style (= rules, bracketed centred titles) --------
    def section(title: str) -> None:
        out.append("=" * w)
        out.append(c("[" + title.center(w - 2) + "]", "low"))
        out.append("=" * w)

    section("PRIVACY REPORT")
    out.append(f"  Stoolie v{__version__}")
    out.append("  " + c(_one_line(TAGLINE, w - 2, g["ell"]), "dim"))
    skipped = f" ({r.files_skipped} skipped)" if r.files_skipped else ""
    out.append(f"  {c('Target ', 'dim')}  {strip_control(r.target)}")
    out.append(
        f"  {c('Scanned', 'dim')}  {format_local_time(strip_control(r.started_at))}{sep}"
        f"{r.files_scanned} files{skipped}{sep}{r.duration:.2f}s"
    )
    if r.scan_warnings:
        status = "INCOMPLETE SCAN" if not r.scan_complete else "SCAN NOTES"
        out += ["", c(status, "medium" if not r.scan_complete else "dim")]
        out += [f"  - {wn}" for wn in r.scan_warnings]
    out.append("")

    # ---- grade panel -------------------------------------------------------
    counts = severity_counts(r.findings)
    gt = GRADE_TOKEN[r.grade]
    score_text = "not scored" if r.score is None else f"{r.score}/100"
    if r.score is None:
        score_part = c(score_text, gt)
    else:
        score_part = c(score_text, gt) + "  " + _boot_bar(r.score, ascii_only)
    count_part = "  ".join(
        f"{marker(s)} " + (f"{counts[s]} {s}" if counts[s] else c(f"0 {s}", "dim")) for s in SEVERITIES
    )
    section("PRIVACY GRADE")
    out.append("  " + c(f"[ {r.grade} ]", gt) + "   " + score_part + "   " + count_part)

    cells = stacked_cells(counts, min(w - 4, 60))
    if cells:
        out += ["", "  " + "".join(c(seg[s] * cells[s], s) for s in SEVERITIES if s in cells)]
    out.append("")
    out.append(textwrap.fill(verdict(r), width=w, initial_indent="  ", subsequent_indent="  "))
    if r.grade == "A" and r.files_scanned:
        out.append("  " + c("Grade A. Nothing here needs urgent attention.", "ok"))
    if r.prev_score is not None and r.score is not None and r.prev_when:
        delta = r.score - r.prev_score
        if delta:
            out.append("  " + c(f"{delta:+d} since your last scan ({r.prev_when}).", "dim"))
        else:
            out.append("  " + c(f"No change since your last scan ({r.prev_when}).", "dim"))
    out.append("")

    actions = top_actions(r.findings, r.score)
    if actions:
        section("FIX THESE FIRST")
        dash = "-" if ascii_only else "—"
        for a in actions:
            out.append(
                f"  {c('[' + a['rule_id'] + ']', a['severity'])} "
                f"{_one_line(a['title'], max(w - 32, 20), g['ell'])} {dash} recover +{a['recovered']} points"
            )
        nxt = path_to_next_grade(r.findings, r.score)
        if nxt:
            out.append("  " + c(nxt, "dim"))
        out.append("")

    # ---- inventory / third parties -------------------------------------------
    section("DATA INVENTORY")
    inv_top = max(r.inventory.values(), default=0) or 1
    for name, n in r.inventory.items():
        filled = round(n / inv_top * 20) if n else 0
        bar = c(g["full"] * filled, "low") + c(g["empty"] * (20 - filled), "dim")
        out.append(f"  {name:<24} {bar} {c(str(n), 'bold') if n else c('0', 'dim')}")
    out.append("")
    section("THIRD-PARTY SHARING")
    if not r.third_parties:
        out.append("  " + c("No external domains found.", "dim"))
    risk_rank = {"high": 0, "medium": 1, "low": 2}
    party_rows = [(t, classify_third_party(t)[1]) for t in r.third_parties]
    party_rows.sort(key=lambda x: (risk_rank[x[1]], -x[0].count, x[0].domain))
    for t, risk in party_rows:
        flag = "  " + c("[plain http]", "high") if t.insecure else ""
        out.append(f"  {strip_control(t.domain):<36} -> {t.service}  " + c(f"{risk} risk", risk) + flag)
    out.append("")

    # ---- findings ------------------------------------------------------------
    section("FINDINGS")
    recovered_by_group = {
        (a["severity"], a["rule_id"]): a["recovered"]
        for a in top_actions(r.findings, r.score, limit=1000)
    }
    if r.findings:
        groups = by_rule(r.findings)
        rule_w = min(max(len(rid) for (_, rid), _ in groups), 24)
        out.append("")
        out.append(
            c(
                f"  {'RULE':<{rule_w}}  {'SEVERITY':<8}  {'COUNT':>5}  {'COST':>5}  FIRST SEEN",
                "dim",
            )
        )
        out.append("  " + g["h"] * (w - 2))
        for (sev, rid), items in groups:
            cost = recovered_by_group.get((sev, rid), 0)
            cost_str = f"-{cost}" if cost else "0"
            first = items[0]
            loc = _one_line(f"{first.file}:{first.line}", max(w - rule_w - 32, 10), g["ell"])
            cost_cell = f"{cost_str:>5}"
            out.append(
                f"  {c(rid.ljust(rule_w), sev)}  {sev:<8}  {len(items):>5}  "
                f"{c(cost_cell, 'bold') if cost else cost_cell}  {loc}"
            )
    truncated = False
    if not r.findings:
        if r.files_scanned:
            out.append("  " + c("[OK]", "ok") + "  No privacy findings")
        else:
            out.append("  " + c("Nothing was scanned.", "dim"))
    current = None
    card_header: str | None = None
    card_body: list[str] = []
    card_sev = ""

    def flush_card() -> None:
        nonlocal card_header
        if card_header is None:
            return
        rail = c("|" if ascii_only else "▌", card_sev)
        lines = [card_header, "  " + rail]
        for raw in card_body:
            for line in raw.split("\n"):
                visible = re.sub(r"\033\[[0-9;]*m", "", line).lstrip()
                if visible.startswith(("Why: ", "Fix: ")):
                    lines.append("  " + rail)
                if not line:
                    lines.append("  " + rail)
                    continue
                m = re.match(r"^(\033\[[0-9;]*m)?    ", line)
                if m:
                    lines.append((m.group(1) or "") + "  " + rail + " " + line[m.end():])
                else:
                    lines.append("  " + rail + " " + line)
        while len(lines) > 2 and lines[-1] == "  " + rail:
            lines.pop()
        out.append("\n".join(lines))
        card_header = None
        card_body.clear()

    for (sev, rid), items in by_rule(r.findings):
        flush_card()
        card_sev = sev
        if sev != current:
            current = sev
            head = f"[ {sev.upper()} ({counts[sev]}) ]"
            fill = g["h"] * max(w - len(head) - 3, 0)
            out += ["", c(head, sev) + "  " + c(fill, "dim")]
        first = items[0]
        confs = Counter(f.confidence for f in items)
        conf = ", ".join(f"{k} {g['times']}{v}" for k, v in confs.most_common())
        tag, n_items = c(f"[{rid}]", sev), c(f"{g['times']}{len(items)}", "bold")
        titles = group_titles(items)
        if len(titles) == 1:
            head = titles[0]
        elif len(titles) <= 3:
            head = " / ".join(titles)
        else:
            head = f"{len(titles)} variants"
        new_n = sum(1 for f in items if f.is_new) if r.baseline_active else 0
        new_tag = c(f"  {new_n} NEW", "high") if new_n else ""
        card_header = f"  {c(seg[sev], sev)} {tag} {n_items}  {head}  " + c(f"(confidence: {conf})", "dim") + new_tag
        if len(titles) > 3:
            wrapped = textwrap.fill(" / ".join(titles), width=w, initial_indent="    ", subsequent_indent="    ")
            card_body.append(wrapped)

        picked, covered = _pick_examples(items, verbose)
        files = Counter(f.file for f in items)
        if len(files) > 1 and len(items) > covered:
            rows = files.most_common(MAX_FILES)
            extra = len(files) - MAX_FILES
            for i, (fname, n) in enumerate(rows):
                last = i == len(rows) - 1 and extra <= 0
                card_body.append(f"    {g['end'] if last else g['tee']} {strip_control(fname)} {g['times']}{n}")
            if extra > 0:
                noun = "file" if extra == 1 else "files"
                card_body.append(c(f"    {g['end']} {g['ell']}and {extra} more {noun}", "dim"))

        locs = [_one_line(f"{f.file}:{f.line}", LOC_MAX, g["ell"]) for f in picked]
        loc_w = max((len(x) for x in locs), default=0)
        room = max(w - loc_w - 11, 20)
        link_base = None
        if color and not ascii_only and target_arg and not target_arg.startswith(("http://", "https://", "git@")):
            link_base = os.path.abspath(target_arg)
        for loc, f in zip(locs, picked, strict=True):
            snippet = MASK_RE.sub(lambda m: c(m.group(), "bold"), _one_line(f.snippet, room, g["ell"]))
            shown_loc = c(loc.ljust(loc_w), "bold")
            if link_base:
                uri = "file://" + pathname2url(os.path.join(link_base, f.file))
                shown_loc = f"\033]8;;{uri}\033\\{shown_loc}\033]8;;\033\\"
            card_body.append(f"    {shown_loc} {c(g['v'], 'dim')} {snippet}")
        if covered < len(items):
            truncated = True
            card_body.append(c(f"    {g['ell']}and {len(items) - covered} more", "dim"))

        if verbose or sev in ("critical", "high"):
            for label, text in (("Why", first.explanation), ("Fix", first.recommendation)):
                prefix = f"    {label}: "
                wrapped = textwrap.fill(
                    " ".join(strip_control(text).split()),
                    width=w,
                    initial_indent=prefix,
                    subsequent_indent=" " * len(prefix),
                )
                card_body.append(c(wrapped, "dim"))
        card_body.append("")

    flush_card()

    # ---- footer ----------------------------------------------------------------
    rule = "=" * w
    facts = []
    if r.files_skipped:
        facts.append(f"{r.files_skipped} skipped")
    if r.files_ignored:
        facts.append(f"{r.files_ignored} excluded by .stoolieignore")
    if r.findings_suppressed:
        facts.append(f"{r.findings_suppressed} suppressed")
    if exit_note:
        facts.append(exit_note)
    hints = []
    if truncated:
        hints.append("--verbose lists every finding")
    raw_target = target_arg if target_arg is not None else r.target
    shown_target = f'"{raw_target}"' if any(ch in raw_target for ch in ' \\"') else raw_target
    hints.append(f"stoolie scan {shown_target} --format html -o report.html for a shareable report")
    hints.append("--fail-on <severity> for CI")
    out.append(rule)
    if facts:
        out.append("  " + sep.join(facts))
    out.append(
        c(
            textwrap.fill(
                "Next: " + sep.join(hints),
                width=w,
                initial_indent="  ",
                subsequent_indent="        ",
                break_long_words=False,  # never split a path or URL: the hint is a copy-paste command
                break_on_hyphens=False,
            ),
            "dim",
        )
    )
    out += [
        f"  Generated by Stoolie v{__version__}. A heuristic scan, not legal advice or certification.",
        rule,
    ]
    # Breathing room: a blank line after every line, except around the glued
    # units: a section header's rule/title/rule block hugs its content (no
    # blank before the opening rule or after the closing one), and the table
    # header stays attached to its rule.
    def _lead(s: str) -> str:  # visible start of a line, ignoring colour codes
        return re.sub(r"^(\033\[[0-9;]*m)+", "", s)

    spaced: list[str] = []
    for i, line in enumerate(out):
        spaced.append(line)
        if not line:
            continue
        nxt = out[i + 1] if i + 1 < len(out) else ""
        if not nxt:
            continue
        if _lead(line).startswith("=") and _lead(nxt).startswith("["):
            continue
        if _lead(line).startswith("[") and _lead(nxt).startswith("="):
            continue
        if "FIRST SEEN" in line:
            continue
        spaced.append("")
    deduped: list[str] = []
    for line in spaced:
        if line == "" and deduped and deduped[-1] == "":
            continue
        deduped.append(line)
    return "\n".join(deduped) + "\n"


def render_summary(
    r: ScanResult,
    color: bool = False,
    ascii_only: bool = False,
    width: int | None = None,
    target_arg: str | None = None,
) -> str:
    """One-screen summary: grade, verdict, counts, top actions, path to the next grade."""
    g = ASCII if ascii_only else UNICODE
    w = _width(width)
    sep = f" {g['sep']} "

    def c(text: str, token: str) -> str:
        return paint(text, token, color)

    counts = severity_counts(r.findings)
    gt = GRADE_TOKEN[r.grade]
    out = [f"STOOLIE summary{sep}{strip_control(r.target)}{sep}{format_local_time(strip_control(r.started_at))}"]
    score_text = "not scored" if r.score is None else f"{r.score}/100"
    count_part = "  ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s]) or "no findings"
    out.append(f"PRIVACY GRADE  {c(r.grade, gt)}  {score_text}   {count_part}")
    out.append(textwrap.fill(verdict(r), width=w, subsequent_indent=""))
    if r.grade == "A" and r.files_scanned:
        out.append(c("Grade A. Nothing here needs urgent attention.", "ok"))
    if r.prev_score is not None and r.score is not None and r.prev_when:
        delta = r.score - r.prev_score
        out.append(
            f"{delta:+d} since your last scan ({r.prev_when})."
            if delta
            else f"No change since your last scan ({r.prev_when})."
        )
    if r.baseline_active:
        new_n = sum(1 for f in r.findings if f.is_new)
        out.append(f"Baseline active: {new_n} new finding(s), {len(r.findings) - new_n} already known.")
    actions = top_actions(r.findings, r.score)
    if actions:
        out.append("")
        out.append("FIX THESE FIRST")
        dash = "-" if ascii_only else "—"
        for a in actions:
            out.append(f"  [{a['rule_id']}] {a['title']} {dash} recover +{a['recovered']} points")
        nxt = path_to_next_grade(r.findings, r.score)
        if nxt:
            out.append(nxt)
    out.append(f"Generated by Stoolie v{__version__}. A heuristic scan, not legal advice or certification.")
    return "\n".join(out) + "\n"
