"""Terminal, HTML and JSON report renderers."""

from __future__ import annotations

import html
import json
import math

from . import __version__
from .models import SEVERITIES, Finding, ScanResult
from .summary import RISK_NOTE, by_rule, classify_third_party, group_titles, severity_counts

TAGLINE = "Your code is informing on your users. Read its statement first."


# ---------------------------------------------------------------------- JSON
def render_json(r: ScanResult) -> str:
    doc = {
        "metadata": {
            "schema_version": "1.0",
            "tool": "stoolie",
            "version": __version__,
            "target": r.target,
            "scanned_at": r.started_at,
            "files_scanned": r.files_scanned,
            "files_skipped": r.files_skipped,
            "skip_reasons": r.skip_reasons,
            "scan_warnings": r.scan_warnings,
            "scan_complete": r.scan_complete,
            "files_ignored": r.files_ignored,
            "findings_suppressed": r.findings_suppressed,
            "duration_seconds": round(r.duration, 3),
        },
        "score": r.score,
        "grade": r.grade,
        "severity_counts": severity_counts(r.findings),
        "inventory": r.inventory,
        "third_parties": [t.to_dict() for t in r.third_parties],
        "findings": [f.to_dict() for f in r.findings],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


# ------------------------------------------------------------------ terminal
def render_terminal(
    r: ScanResult,
    color: bool = False,
    verbose: bool = False,
    ascii_only: bool = False,
    exit_note: str | None = None,
) -> str:
    from .terminal import render_terminal as _render

    return _render(r, color=color, verbose=verbose, ascii_only=ascii_only, exit_note=exit_note)


# ---------------------------------------------------------------------- HTML
_BASE_CSS = """
:root{--bg:#0d1117;--panel:#161b22;--line:#30363d;--text:#e6edf3;__THEME__;--muted:var(--dim)}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
main{max-width:980px;margin:0 auto;padding:24px 20px 48px}
.mono,.brand,.chip,.rule,.loc,pre,td.n,.gl{font-family:ui-monospace,Menlo,Consolas,monospace}
.bar{position:sticky;top:0;z-index:5;background:var(--panel);border-bottom:1px solid var(--line)}
.bar-in{max-width:980px;margin:0 auto;padding:9px 20px;display:flex;gap:12px;align-items:center;flex-wrap:wrap}
.brand{font-weight:700;font-size:13px;letter-spacing:.3em;color:var(--muted)}.brand i{font-style:normal;letter-spacing:0;margin-left:8px;font-weight:400}
.tgt{font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:34ch}.sp{flex:1}
.gp{display:inline-flex;align-items:center;justify-content:center;width:28px;height:28px;border-radius:50%;border:2px solid currentColor;font:800 15px ui-monospace,Menlo,Consolas,monospace}
.g-A,.g-B{color:var(--ok)}.g-C{color:var(--medium)}.g-D{color:var(--high)}.g-F{color:var(--critical)}.g-NA{color:var(--muted)}
h1{margin:22px 0 2px;font-size:26px}.tag{color:var(--muted);margin:0 0 4px}.meta{color:var(--muted);font-size:13px;margin:0 0 20px}
h2{font-size:15px;margin:32px 0 10px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}
h3{font-size:14px;margin:22px 0 8px}
.hero{display:flex;gap:28px;align-items:center;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:22px;flex-wrap:wrap}
.grade{width:140px;height:140px;flex:none}.grade svg{width:100%;height:100%;display:block}
.trk{fill:none;stroke:var(--line);stroke-width:10}.arc{fill:none;stroke:currentColor;stroke-width:10;stroke-linecap:round}
.gl{fill:currentColor;font-size:54px;font-weight:800}.gs{fill:var(--muted);font:600 14px ui-monospace,Menlo,Consolas,monospace}
.hero-r{flex:1;min-width:260px}.score{font-size:30px;font-weight:700}.hero .meta{margin:2px 0 12px}
.stack{display:flex;height:12px;border-radius:6px;overflow:hidden;background:var(--line);margin:0 0 12px}
.stack span{min-width:6px}.seg-critical{background:var(--critical)}.seg-high{background:var(--high)}
.seg-medium{background:var(--medium)}.seg-low{background:var(--low)}
.chip{display:inline-block;padding:2px 9px;border-radius:999px;font-weight:600;font-size:12px;border:1px solid currentColor;margin-right:6px}
.sev-critical{color:var(--critical)}.sev-high{color:var(--high)}.sev-medium{color:var(--medium)}.sev-low{color:var(--low)}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:9px 14px;border-bottom:1px solid var(--line);font-size:14px;vertical-align:top}
th{color:var(--muted);font-weight:600;background:#11161d}tr:last-child td{border-bottom:0}
td.n{text-align:right;width:70px}.recv{color:var(--muted);font-size:13px}
.bars{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:8px 16px}
.brow{display:flex;gap:12px;align-items:center;padding:6px 0}.brow .lbl{width:190px;font-size:14px}
.track{flex:1;height:10px;background:var(--line);border-radius:5px;overflow:hidden}.fill{height:100%;background:var(--low);border-radius:5px}
.brow .num{width:48px;text-align:right;font:600 13px ui-monospace,Menlo,Consolas,monospace}.zero{color:var(--muted)}
details{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin:8px 0}
summary{cursor:pointer;padding:11px 16px;list-style:none;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
summary::-webkit-details-marker{display:none}summary::before{content:"\\25B8";color:var(--muted);width:14px}
details[open]>summary::before{content:"\\25BE"}
.rule{font-size:12px;color:var(--muted)}.count{margin-left:auto;font:700 13px ui-monospace,Menlo,Consolas,monospace;color:var(--muted)}
.gbody{border-top:1px solid var(--line);padding:6px 16px 14px}.gbody p{margin:8px 0;font-size:14px}.gbody p b{color:var(--muted);font-weight:600}
.occ{margin-top:10px;font-size:13px}.occ td{padding:6px 10px}.loc{color:var(--low);white-space:nowrap}.conf{color:var(--muted);white-space:nowrap}
pre{margin:0;white-space:pre-wrap;word-break:break-all;font-size:13px}
.clean{display:flex;gap:10px;align-items:center;border:1px solid var(--ok);color:var(--ok);background:var(--panel);border-radius:10px;padding:12px 16px;font-weight:600}
.insecure{color:var(--critical);font-weight:600;margin-left:6px;font-size:12px}.empty{color:var(--ok);padding:14px 0}
ul.warn,ul.note{margin:8px 0 16px;padding-left:20px}ul.warn{color:var(--medium)}ul.note{color:var(--muted)}
footer{margin-top:40px;padding-top:16px;border-top:1px solid var(--line);color:var(--muted);font-size:13px}footer p{margin:4px 0}
@media (max-width:640px){.brow .lbl{width:120px}.tgt{max-width:16ch}}
@media print{
:root{--bg:#fff;--panel:#fff;--line:#cfd4da;--text:#111;--muted:#555}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
.bar{position:static}th{background:#f3f4f6}details{break-inside:avoid}
details::details-content{content-visibility:visible;display:block;height:auto}
}
"""


def _css() -> str:
    from .theme import css_vars

    return _BASE_CSS.replace("__THEME__", css_vars())


_RING_R = 52
_RING_C = 2 * math.pi * _RING_R


def _ring(r: ScanResult) -> str:
    e = html.escape
    score_text = "not scored" if r.score is None else f"{r.score} / 100"
    arc = ""
    if r.score:
        arc = (
            f'<circle class="arc" cx="70" cy="70" r="{_RING_R}" stroke-dasharray="{_RING_C * r.score / 100:.1f} '
            f'{_RING_C:.1f}" transform="rotate(-90 70 70)"/>'
        )
    return (
        f'<svg viewBox="0 0 140 140" role="img" aria-label="Privacy grade {e(r.grade)}, {score_text}">'
        f'<circle class="trk" cx="70" cy="70" r="{_RING_R}"/>{arc}'
        f'<text class="gl" x="70" y="66" text-anchor="middle" dominant-baseline="central">{e(r.grade)}</text>'
        f'<text class="gs" x="70" y="102" text-anchor="middle">{score_text}</text></svg>'
    )


def _third_party_html(r: ScanResult) -> str:
    e = html.escape
    if not r.third_parties:
        return '<p class="empty">No external domains found.</p>'
    rows = []
    for t in r.third_parties:
        receives, risk = classify_third_party(t)
        company = f' <span class="recv">({e(t.company)})</span>' if t.company else ""
        plain = '<span class="insecure">plain http</span>' if t.insecure else ""
        rows.append(
            f'<tr><td class="mono">{e(t.domain)}</td><td>{e(t.service)}{company}</td>'
            f'<td class="recv">{e(receives)}</td>'
            f'<td><span class="chip sev-{risk}">{risk.upper()}</span>{plain}</td><td class="n">{t.count}</td></tr>'
        )
    return (
        "<table><tr><th>Domain</th><th>Service</th><th>What it may receive</th><th>Risk</th><th>Refs</th></tr>"
        + "".join(rows)
        + f'</table><p class="recv">{e(RISK_NOTE)}</p>'
    )


def _group_html(sev: str, rid: str, items: list[Finding]) -> str:
    e = html.escape
    first = items[0]
    rows = "".join(
        f'<tr><td class="loc">{e(f.file)}:{f.line}</td><td><pre>{e(f.snippet)}</pre></td>'
        f'<td class="conf">{e(f.confidence)}</td></tr>'
        for f in items
    )
    open_attr = " open" if sev in ("critical", "high") else ""
    return (
        f'<details{open_attr}><summary><span class="chip sev-{sev}">{sev.upper()}</span>'
        f'<span class="rule">{e(rid)}</span><b>{e(" / ".join(group_titles(items)))}</b><span class="count">&times;{len(items)}</span></summary>'
        f'<div class="gbody"><p><b>Why it matters:</b> {e(first.explanation)}</p>'
        f"<p><b>Recommendation:</b> {e(first.recommendation)}</p>"
        f'<table class="occ"><tr><th>Location</th><th>Snippet</th><th>Confidence</th></tr>{rows}</table></div></details>'
    )


def render_html(r: ScanResult) -> str:
    e = html.escape
    counts = severity_counts(r.findings)
    chips = "".join(f'<span class="chip sev-{s}">{counts[s]} {s}</span>' for s in SEVERITIES)
    stack = "".join(f'<span class="seg-{s}" style="flex:{counts[s]} 1 0"></span>' for s in SEVERITIES if counts[s])
    stack_html = f'<div class="stack" aria-hidden="true">{stack}</div>' if stack else ""

    top = max(r.inventory.values(), default=0) or 1
    inv_html = '<p class="empty">No personal data detected.</p>' if not any(r.inventory.values()) else None
    inv = "".join(
        f'<div class="brow"><span class="lbl">{e(k)}</span><div class="track">'
        f'<div class="fill" style="width:{v / top * 100:.1f}%"></div></div>'
        f'<span class="num{"" if v else " zero"}">{v}</span></div>'
        for k, v in r.inventory.items()
    )

    groups: list[str] = []
    current = None
    for (sev, rid), items in by_rule(r.findings):
        if sev != current:
            current = sev
            groups.append(f'<h3 class="sev-{sev}">{sev.upper()} &middot; {counts[sev]}</h3>')
        groups.append(_group_html(sev, rid, items))
    if r.files_scanned:
        clean = '<div class="clean"><span aria-hidden="true">&#10003;</span> No privacy findings. Nice work.</div>'
    else:
        clean = '<p class="empty">Nothing was scanned.</p>'
    findings_html = "".join(groups) or clean

    score_html = "Not scored" if r.score is None else f"{r.score} / 100"
    grade_class = r.grade.replace("/", "")
    skip_meta = f" &middot; {r.files_skipped} skipped" if r.files_skipped else ""
    meta = f"Scanned {e(r.started_at)} &middot; {r.files_scanned} files{skip_meta} &middot; {r.duration:.2f}s"
    warn_html = ""
    if r.scan_warnings:
        items_html = "".join(f"<li>{e(w)}</li>" for w in r.scan_warnings)
        label = "Incomplete Scan" if not r.scan_complete else "Scan Notes"
        warn_html = f'<h2>{label}</h2><ul class="{"note" if r.scan_complete else "warn"}">{items_html}</ul>'

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Stoolie Privacy Report - {e(r.target)}</title><style>{_css()}</style></head>
<body>
<header class="bar"><div class="bar-in"><span class="brand">STOOLIE<i>v{__version__}</i></span>
<span class="tgt">{e(r.target)}</span><span class="sp"></span>
<span class="gp g-{grade_class}">{e(r.grade)}</span><b>{score_html}</b>{chips}</div></header>
<main>
<h1>Privacy Report: {e(r.target)}</h1><p class="tag">{e(TAGLINE)}</p><p class="meta">{meta}</p>
<section class="hero"><div class="grade g-{grade_class}">{_ring(r)}</div><div class="hero-r">
<div class="score">{score_html}</div><div class="meta">{r.files_scanned} files scanned &middot; {r.duration:.2f}s</div>
{stack_html}{chips}</div></section>
{warn_html}<h2>Data Inventory</h2>{inv_html or f'<div class="bars">{inv}</div>'}
<h2>Third-Party Sharing</h2>{_third_party_html(r)}
<h2>Findings</h2>{findings_html}
<footer><p>Generated by Stoolie v{__version__} &middot; Faizan Ahmed</p>
<p>The score is a simple heuristic, not legal advice or a compliance certification.</p></footer>
</main></body></html>
"""


def render(
    r: ScanResult,
    fmt: str,
    color: bool = False,
    verbose: bool = False,
    ascii_only: bool = False,
    exit_note: str | None = None,
) -> str:
    if fmt == "json":
        return render_json(r)
    if fmt == "html":
        return render_html(r)
    return render_terminal(r, color=color, verbose=verbose, ascii_only=ascii_only, exit_note=exit_note)
