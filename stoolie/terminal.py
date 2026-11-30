"""Terminal renderer: boxed header, grade panel, severity bar, findings grouped by rule."""

from __future__ import annotations

import re
import shutil
import sys
import textwrap
from collections import Counter
from typing import Any

from . import __version__
from .models import SEVERITIES, Finding, ScanResult, strip_control
from .report import TAGLINE
from .summary import by_rule, classify_third_party, group_titles, severity_counts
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
    seg={"critical": "#", "high": "%", "medium": "+", "low": "."},
)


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
) -> str:
    g = ASCII if ascii_only else UNICODE
    w = _width(width)
    sep = f" {g['sep']} "

    def c(text: str, token: str) -> str:
        return paint(text, token, color)

    # With colour: one solid block colour per severity. Without: a distinct glyph
    # per severity, so meaning never depends on colour alone.
    seg = {s: g["full"] for s in SEVERITIES} if color else g["seg"]

    def marker(s: str) -> str:
        return c(g["dot"], s) if color else seg[s]

    out: list[str] = []

    # ---- header panel --------------------------------------------------------
    inner = w - 2

    def row(parts: list[tuple[str, str | None]], right: str = "") -> str:
        plain = sum(len(t) for t, _ in parts)
        gap = " " * max(inner - 2 - plain - len(right), 1)
        body = "".join(c(t, tok) if tok else t for t, tok in parts)
        return g["v"] + " " + body + gap + c(right, "dim") + " " + g["v"]

    out.append(g["tl"] + g["h"] * inner + g["tr"])
    out.append(row([("STOOLIE", "bold"), ("  Privacy Report", None)], f"v{__version__}"))
    out.append(row([(_one_line(TAGLINE, inner - 2, g["ell"]), "dim")]))
    out.append(g["bl"] + g["h"] * inner + g["br"])
    skipped = f" ({r.files_skipped} skipped)" if r.files_skipped else ""
    out.append(f"  {c('Target ', 'dim')}  {strip_control(r.target)}")
    out.append(
        f"  {c('Scanned', 'dim')}  {strip_control(r.started_at)}{sep}{r.files_scanned} files{skipped}{sep}"
        f"{r.duration:.2f}s"
    )
    if r.scan_warnings:
        status = "INCOMPLETE SCAN" if not r.scan_complete else "SCAN NOTES"
        out += ["", c(status, "medium" if not r.scan_complete else "dim")]
        out += [f"  - {wn}" for wn in r.scan_warnings]
    out.append("")

    # ---- grade panel -------------------------------------------------------
    counts = severity_counts(r.findings)
    gt = GRADE_TOKEN[r.grade]
    box = 9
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
    out.append("  " + g["tl"] + g["h"] * box + g["tr"])
    out.append("  " + g["v"] + c(c(f"{r.grade:^{box}}", "bold"), gt) + g["v"] + "   " + score_part)
    out.append("  " + g["bl"] + g["h"] * box + g["br"] + "   " + count_part)

    cells = stacked_cells(counts, min(w - 4, 60))
    if cells:
        out += ["", "  " + "".join(c(seg[s] * cells[s], s) for s in SEVERITIES if s in cells)]
    out.append("")

    # ---- inventory / third parties -------------------------------------------
    out.append(c("DATA INVENTORY", "bold"))
    for name, n in r.inventory.items():
        out.append(f"  {name:<24} {c(str(n), 'bold') if n else c('0', 'dim')}")
    out.append("")
    out.append(c("THIRD-PARTY SHARING", "bold"))
    if not r.third_parties:
        out.append("  " + c("No external domains found.", "dim"))
    for t in r.third_parties:
        _, risk = classify_third_party(t)
        flag = "  " + c("[plain http]", "high") if t.insecure else ""
        out.append(f"  {strip_control(t.domain):<36} -> {t.service}  " + c(f"{risk} risk", risk) + flag)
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
    for (sev, rid), items in by_rule(r.findings):
        if sev != current:
            current = sev
            out += ["", c(f"{sev.upper()} ({counts[sev]})", sev)]
        first = items[0]
        confs = Counter(f.confidence for f in items)
        conf = ", ".join(f"{k} {g['times']}{v}" for k, v in confs.most_common())
        tag, n_items = c(f"[{rid}]", sev), c(f"{g['times']}{len(items)}", "bold")
        titles = group_titles(items)
        head = titles[0] if len(titles) == 1 else f"{len(titles)} variants"
        out.append(f"  {tag} {n_items}  {head}  " + c(f"(confidence: {conf})", "dim"))
        if len(titles) > 1:
            wrapped = textwrap.fill(" / ".join(titles), width=w, initial_indent="    ", subsequent_indent="    ")
            out.append(wrapped)

        picked, covered = _pick_examples(items, verbose)
        files = Counter(f.file for f in items)
        if len(files) > 1 and len(items) > covered:
            rows = files.most_common(MAX_FILES)
            extra = len(files) - MAX_FILES
            for i, (fname, n) in enumerate(rows):
                last = i == len(rows) - 1 and extra <= 0
                out.append(f"    {g['end'] if last else g['tee']} {strip_control(fname)} {g['times']}{n}")
            if extra > 0:
                noun = "file" if extra == 1 else "files"
                out.append(c(f"    {g['end']} {g['ell']}and {extra} more {noun}", "dim"))

        locs = [_one_line(f"{f.file}:{f.line}", LOC_MAX, g["ell"]) for f in picked]
        loc_w = max((len(x) for x in locs), default=0)
        room = max(w - loc_w - 11, 20)
        for loc, f in zip(locs, picked, strict=True):
            snippet = MASK_RE.sub(lambda m: c(m.group(), "bold"), _one_line(f.snippet, room, g["ell"]))
            out.append(f"    {c(loc.ljust(loc_w), 'bold')} {c(g['v'], 'dim')} {snippet}")
        if covered < len(items):
            truncated = True
            out.append(c(f"    {g['ell']}and {len(items) - covered} more", "dim"))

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

    # ---- footer ----------------------------------------------------------------
    rule = g["h"] * w
    facts = [f"{r.files_scanned} files scanned", f"{r.duration:.2f}s"]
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
    hints.append("--format html -o report.html for a shareable report")
    hints.append("--fail-on <severity> for CI")
    out += [rule, "  " + sep.join(facts)]
    out.append(
        c(textwrap.fill("Next: " + sep.join(hints), width=w, initial_indent="  ", subsequent_indent="        "), "dim")
    )
    out += [
        f"  Generated by Stoolie v{__version__}. A heuristic scan, not legal advice or certification.",
        rule,
    ]
    return "\n".join(out) + "\n"
