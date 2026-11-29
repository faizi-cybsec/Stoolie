"""Terminal, HTML and JSON report renderers."""

from __future__ import annotations

import html
import json

from . import __version__
from .models import SEVERITIES, Finding, ScanResult

TAGLINE = "Your code is informing on your users. Read its statement first."


# ------------------------------------------------------------------ helpers
def severity_counts(findings: list[Finding]) -> dict[str, int]:
    return {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}


def _group(findings: list[Finding]) -> dict[str, list[Finding]]:
    return {s: [f for f in findings if f.severity == s] for s in SEVERITIES}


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
def render_terminal(r: ScanResult, color: bool = False, verbose: bool = False, ascii_only: bool = False) -> str:
    """Draw the terminal report (implemented in :mod:`stoolie.terminal`)."""
    # Imported here because terminal.py imports TAGLINE from this module.
    from . import terminal

    return terminal.render_terminal(r, color=color, verbose=verbose, ascii_only=ascii_only)


# ---------------------------------------------------------------------- HTML
_CSS = """
:root{--bg:#0d1117;--panel:#161b22;--line:#30363d;--text:#e6edf3;--muted:#8b949e;
--critical:#ff5c5c;--high:#f0883e;--medium:#d29922;--low:#58a6ff;--ok:#3fb950}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
main{max-width:980px;margin:0 auto;padding:32px 20px 48px}
.brand{font:700 14px ui-monospace,Menlo,Consolas,monospace;letter-spacing:.3em;color:var(--muted)}
h1{margin:6px 0 4px;font-size:26px}.tag{color:var(--muted);margin:0 0 24px}
h2{font-size:16px;margin:32px 0 10px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}
.hero{display:flex;gap:24px;align-items:center;background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:22px;flex-wrap:wrap}
.grade{width:96px;height:96px;border-radius:50%;display:flex;align-items:center;justify-content:center;font:800 52px ui-monospace,Menlo,Consolas,monospace;border:4px solid currentColor}
.g-A,.g-B{color:var(--ok)}.g-C{color:var(--medium)}.g-D{color:var(--high)}.g-F{color:var(--critical)}.g-NA{color:var(--muted)}
.score{font-size:30px;font-weight:700}.meta{color:var(--muted);font-size:13px;margin:2px 0 10px}
.chip{display:inline-block;padding:2px 9px;border-radius:999px;font:600 12px ui-monospace,Menlo,Consolas,monospace;border:1px solid currentColor;margin-right:6px}
.sev-critical{color:var(--critical)}.sev-high{color:var(--high)}.sev-medium{color:var(--medium)}.sev-low{color:var(--low)}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:9px 14px;border-bottom:1px solid var(--line);font-size:14px}
th{color:var(--muted);font-weight:600;background:#11161d}tr:last-child td{border-bottom:0}
td.n{font-family:ui-monospace,Menlo,Consolas,monospace;text-align:right;width:80px}
details{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin:10px 0}
summary{cursor:pointer;padding:12px 16px;font-weight:600;list-style:none}
summary::-webkit-details-marker{display:none}summary::before{content:"\\25B8  ";color:var(--muted)}
details[open]>summary::before{content:"\\25BE  "}
.finding{border-top:1px solid var(--line);padding:14px 16px}
.fh{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.rule{font:12px ui-monospace,Menlo,Consolas,monospace;color:var(--muted)}
.conf{margin-left:auto;color:var(--muted);font-size:12px}.loc{font:13px ui-monospace,Menlo,Consolas,monospace;color:var(--low);margin:6px 0}
pre{margin:6px 0 10px;padding:9px 12px;background:#0a0e13;border:1px solid var(--line);border-radius:6px;overflow-x:auto;font-size:13px;white-space:pre-wrap;word-break:break-all}
.finding p{margin:4px 0;font-size:14px}.finding b{color:var(--muted);font-weight:600}
.insecure{color:var(--critical);font-weight:600}.empty{color:var(--ok);padding:14px 0}
footer{margin-top:40px;padding-top:16px;border-top:1px solid var(--line);color:var(--muted);font-size:13px}
"""


def render_html(r: ScanResult) -> str:
    e = html.escape
    counts = severity_counts(r.findings)
    chips = "".join(f'<span class="chip sev-{s}">{counts[s]} {s}</span>' for s in SEVERITIES)
    inv = "".join(f'<tr><td>{e(k)}</td><td class="n">{v}</td></tr>' for k, v in r.inventory.items())
    if r.third_parties:
        tp = "".join(
            f"<tr><td>{e(t.domain)}</td><td>{e(t.service)}</td><td>{e(t.company or '')}</td>"
            f'<td class="n">{t.count}</td><td>{"<span class=insecure>plain http</span>" if t.insecure else "https"}</td></tr>'
            for t in r.third_parties
        )
        tp_html = (
            "<table><tr><th>Domain</th><th>Service</th><th>Company</th><th>Refs</th><th>Transport</th></tr>"
            + tp
            + "</table>"
        )
    else:
        tp_html = '<p class="empty">No external domains found.</p>'

    groups = []
    for sev, items in _group(r.findings).items():
        if not items:
            continue
        body = "".join(
            f'<div class="finding"><div class="fh"><span class="chip sev-{sev}">{sev.upper()}</span>'
            f'<span class="rule">{e(f.rule_id)}</span><b style="color:var(--text)">{e(f.title)}</b>'
            f'<span class="conf">confidence: {e(f.confidence)}</span></div>'
            f'<div class="loc">{e(f.file)}:{f.line}</div><pre>{e(f.snippet)}</pre>'
            f"<p><b>Why it matters:</b> {e(f.explanation)}</p><p><b>Recommendation:</b> {e(f.recommendation)}</p></div>"
            for f in items
        )
        open_attr = " open" if sev in ("critical", "high") else ""
        groups.append(
            f'<details{open_attr}><summary><span class="chip sev-{sev}">{sev.upper()}</span> {len(items)} finding(s)</summary>{body}</details>'
        )
    none_text = "No privacy findings. Nice work." if r.files_scanned else "Nothing was scanned."
    findings_html = "".join(groups) or f'<p class="empty">{none_text}</p>'
    score_html = "Not scored" if r.score is None else f"{r.score} / 100"
    grade_class = r.grade.replace("/", "")

    skip_meta = f" &middot; {r.files_skipped} skipped" if r.files_skipped else ""
    warn_html = ""
    if r.scan_warnings:
        items_html = "".join(f"<li>{e(w)}</li>" for w in r.scan_warnings)
        label = "Incomplete Scan" if not r.scan_complete else "Scan Notes"
        warn_html = (
            f'<h2>{label}</h2><ul style="color:var(--medium);margin:8px 0 16px;padding-left:20px">{items_html}</ul>'
        )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Stoolie Privacy Report - {e(r.target)}</title><style>{_CSS}</style></head>
<body><main>
<div class="brand">STOOLIE</div><h1>Privacy Report: {e(r.target)}</h1><p class="tag">{e(TAGLINE)}</p>
<section class="hero"><div class="grade g-{grade_class}">{r.grade}</div><div>
<div class="score">{score_html}</div>
<div class="meta">{r.files_scanned} files scanned{skip_meta} &middot; {r.duration:.2f}s &middot; {e(r.started_at)}</div>{chips}</div></section>
{warn_html}<h2>Data Inventory</h2><table><tr><th>Category</th><th>Findings</th></tr>{inv}</table>
<h2>Third-Party Sharing</h2>{tp_html}
<h2>Findings</h2>{findings_html}
<footer>Generated by Stoolie v{__version__} &middot; Faizan Ahmed &middot; The score is a simple heuristic, not legal advice or a compliance certification.</footer>
</main></body></html>
"""


def render(r: ScanResult, fmt: str, color: bool = False, verbose: bool = False, ascii_only: bool = False) -> str:
    """Render ``r`` as "terminal", "html" or "json".

    ``color``, ``verbose`` and ``ascii_only`` apply to terminal output only.
    """
    if fmt == "json":
        return render_json(r)
    if fmt == "html":
        return render_html(r)
    return render_terminal(r, color=color, verbose=verbose, ascii_only=ascii_only)
