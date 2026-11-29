"""Terminal renderer (phase 1): grade panel, severity bar, findings grouped by rule."""

from __future__ import annotations

import shutil
import sys
import textwrap
from collections import Counter
from typing import Any

from . import __version__
from .models import SEVERITIES, Finding, ScanResult, strip_control
from .report import TAGLINE
from .theme import GRADE_TOKEN, paint

EXAMPLES = 3  # example lines per rule when not --verbose
MAX_FILES = 5  # per-file breakdown rows per rule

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
    seg={"critical": "#", "high": "%", "medium": "+", "low": "."},
)


def _width(width: int | None) -> int:
    if width:
        return width
    cols = shutil.get_terminal_size((80, 24)).columns if sys.stdout.isatty() else 80
    return max(60, min(cols, 100))


def _counts(findings: list[Finding]) -> dict[str, int]:
    return {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}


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


def _by_rule(findings: list[Finding]) -> list[tuple[tuple[str, str], list[Finding]]]:
    groups: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        groups.setdefault((f.severity, f.rule_id), []).append(f)
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return sorted(groups.items(), key=lambda kv: (order[kv[0][0]], -len(kv[1]), kv[0][1]))


def _one_line(text: str, limit: int, ell: str) -> str:
    text = " ".join(strip_control(text).split())
    return text if len(text) <= limit else text[: max(limit - len(ell), 1)] + ell


def render_terminal(
    r: ScanResult,
    color: bool = False,
    verbose: bool = False,
    ascii_only: bool = False,
    width: int | None = None,
) -> str:
    g = ASCII if ascii_only else UNICODE
    w = _width(width)

    def c(text: str, token: str) -> str:
        return paint(text, token, color)

    # With colour: one solid block colour per severity. Without: a distinct glyph
    # per severity, so meaning never depends on colour alone.
    seg = {s: g["full"] for s in SEVERITIES} if color else g["seg"]

    def marker(s: str) -> str:
        return c(g["dot"], s) if color else seg[s]

    out: list[str] = []
    rule = g["h"] * w
    out += [rule, c("  STOOLIE", "bold") + "  Privacy Report", c("  " + TAGLINE, "dim"), rule]
    skip_info = f"    Files skipped: {r.files_skipped}" if r.files_skipped else ""
    out.append(
        f"  Target: {strip_control(r.target)}    Files scanned: {r.files_scanned}{skip_info}"
        f"    Scan time: {r.duration:.2f}s"
    )
    if r.scan_warnings:
        status = "INCOMPLETE SCAN" if not r.scan_complete else "SCAN NOTES"
        out += ["", c(status, "medium" if not r.scan_complete else "dim")]
        out += [f"  - {wn}" for wn in r.scan_warnings]
    out.append("")

    # ---- grade panel -------------------------------------------------------
    counts = _counts(r.findings)
    gt = GRADE_TOKEN[r.grade]
    inner = 9
    score_text = "not scored" if r.score is None else f"{r.score}/100"
    if r.score is None:
        score_part = c(score_text, gt)
    else:
        n = round(r.score / 100 * 20)
        score_part = c(score_text, gt) + "  " + c(g["full"] * n, gt) + c(g["empty"] * (20 - n), "dim")
    count_part = "  ".join(
        f"{marker(s)} " + (f"{counts[s]} {s}" if counts[s] else c(f"0 {s}", "dim")) for s in SEVERITIES
    )
    out.append("  " + c("PRIVACY GRADE", "dim"))
    out.append("  " + g["tl"] + g["h"] * inner + g["tr"])
    out.append("  " + g["v"] + c(c(f"{r.grade:^{inner}}", "bold"), gt) + g["v"] + "   " + score_part)
    out.append("  " + g["bl"] + g["h"] * inner + g["br"] + "   " + count_part)

    cells = stacked_cells(counts, min(w - 4, 60))
    if cells:
        out += ["", "  " + "".join(c(seg[s] * cells[s], s) for s in SEVERITIES if s in cells)]
    out.append("")

    # ---- inventory / third parties (unchanged content) -----------------------
    out.append(c("DATA INVENTORY", "bold"))
    for name, n in r.inventory.items():
        out.append(f"  {name:<24} {c(str(n), 'bold') if n else c('0', 'dim')}")
    out.append("")
    out.append(c("THIRD-PARTY SHARING", "bold"))
    if not r.third_parties:
        out.append("  " + c("No external domains found.", "dim"))
    for t in r.third_parties:
        flag = "  " + c("[plain http]", "high") if t.insecure else ""
        out.append(f"  {strip_control(t.domain):<38} -> {t.service}{flag}")
    out.append("")

    # ---- findings ------------------------------------------------------------
    out.append(c("FINDINGS", "bold"))
    truncated = False
    if not r.findings:
        if r.files_scanned:
            text = f" {g['ok']} No privacy findings "
            out.append("  " + c(g["tl"] + g["h"] * len(text) + g["tr"], "ok"))
            out.append("  " + c(g["v"] + text + g["v"], "ok"))
            out.append("  " + c(g["bl"] + g["h"] * len(text) + g["br"], "ok"))
        else:
            out.append("  " + c("Nothing was scanned.", "dim"))
    current = None
    for (sev, rid), items in _by_rule(r.findings):
        if sev != current:
            current = sev
            total = counts[sev]
            out += ["", c(f"{sev.upper()} ({total})", sev)]
        first = items[0]
        confs = Counter(f.confidence for f in items)
        conf = ", ".join(f"{k} {g['times']}{v}" for k, v in confs.most_common())
        out.append(
            f"  [{rid}] {g['times']}{len(items)}  {strip_control(first.title)}  " + c(f"(confidence: {conf})", "dim")
        )

        files = Counter(f.file for f in items)
        shown = items if verbose else items[:EXAMPLES]
        if len(files) > 1 and len(items) > len(shown):
            rows = files.most_common(MAX_FILES)
            for i, (fname, n) in enumerate(rows):
                last = i == len(rows) - 1 and len(files) <= MAX_FILES
                out.append(f"    {g['end'] if last else g['tee']} {strip_control(fname)} {g['times']}{n}")
            if len(files) > MAX_FILES:
                out.append(c(f"    {g['end']} {g['ell']}and {len(files) - MAX_FILES} more files", "dim"))
        for f in shown:
            loc = f"{strip_control(f.file)}:{f.line}"
            room = max(w - len(loc) - 8, 20)
            out.append(f"    {loc}   {_one_line(f.snippet, room, g['ell'])}")
        if len(items) > len(shown):
            truncated = True
            out.append(c(f"    {g['ell']}and {len(items) - len(shown)} more", "dim"))

        for label, text in (("Why", first.explanation), ("Fix", first.recommendation)):
            prefix = f"    {label}: "
            wrapped = textwrap.fill(
                " ".join(strip_control(text).split()),
                width=w,
                initial_indent=prefix,
                subsequent_indent=" " * len(prefix),
            )
            out.append(c(wrapped, "dim"))
        out.append("")

    if truncated:
        out.append(
            c("  Showing examples only. --verbose lists every finding; --format html for the full report.", "dim")
        )
    out += [
        rule,
        f"  Generated by Stoolie v{__version__}. A heuristic scan, not legal advice or certification.",
        rule,
    ]
    return "\n".join(out) + "\n"
