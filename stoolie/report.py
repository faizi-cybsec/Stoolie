"""Terminal, HTML and JSON report renderers."""

from __future__ import annotations

import html
import json
import math

from . import __version__
from .models import SEVERITIES, Finding, ScanResult
from .summary import (
    RISK_NOTE,
    by_rule,
    classify_third_party,
    group_titles,
    path_to_next_grade,
    privacy_checklist,
    severity_counts,
    top_actions,
    verdict,
)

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
            "baseline_active": r.baseline_active,
            "duration_seconds": round(r.duration, 3),
        },
        "score": r.score,
        "grade": r.grade,
        "severity_counts": severity_counts(r.findings),
        "inventory": r.inventory,
        "third_parties": [t.to_dict() for t in r.third_parties],
        "findings": [_finding_dict(f, r.baseline_active) for f in r.findings],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


def _finding_dict(f: Finding, baseline_active: bool) -> dict:
    d = f.to_dict()
    if not baseline_active:
        d.pop("is_new", None)  # the field only exists when a baseline is in play
    return d


# ------------------------------------------------------------------ terminal
def render_terminal(
    r: ScanResult,
    color: bool = False,
    verbose: bool = False,
    ascii_only: bool = False,
    exit_note: str | None = None,
    target_arg: str | None = None,
) -> str:
    from .terminal import render_terminal as _render

    return _render(r, color=color, verbose=verbose, ascii_only=ascii_only, exit_note=exit_note, target_arg=target_arg)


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
.verdict{font-size:16px;margin:12px 0 0}
.actions{margin-top:14px}.actions h3{margin:0 0 6px;font-size:13px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}.actions ol{margin:0;padding-left:20px}.actions li{margin:3px 0;font-size:14px}.actions .path{margin:8px 0 0;color:var(--muted);font-size:13.5px}
.filters{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:0 0 14px}
.fchip{display:inline-block;padding:2px 10px;border-radius:999px;font-weight:600;font-size:12px;border:1px solid var(--line);color:var(--muted);cursor:pointer;background:var(--panel)}
.fchip.on{border-color:currentColor;color:var(--text)}
.filters select,.filters input{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:8px;padding:5px 8px;font-size:13px}
.copybtn{background:var(--panel);color:var(--low);border:1px solid var(--line);border-radius:8px;padding:3px 10px;font-size:12px;cursor:pointer}
ul.check{list-style:none;padding-left:2px}ul.check li{margin:7px 0;padding-left:24px;position:relative}
ul.check li::before{content:"\2610";position:absolute;left:0;color:var(--muted)}
.node{fill:var(--panel);stroke:var(--line)}.nlabel{fill:var(--text);font-size:11px}.slabel{fill:var(--muted);font-size:10px}
@media (max-width:640px){.brow .lbl{width:120px}.tgt{max-width:16ch}}
@media print{
:root{--bg:#fff;--panel:#fff;--line:#cfd4da;--text:#111;--muted:#555}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}
.bar{position:static}th{background:#f3f4f6}details{break-inside:avoid}
details::details-content{content-visibility:visible;display:block;height:auto}
.filters{display:none}details.fgroup{display:block!important}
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


def _group_html(sev: str, rid: str, items: list[Finding], baseline_active: bool = False) -> str:
    e = html.escape
    first = items[0]
    rows = "".join(
        f'<tr><td class="loc">{e(f.file)}:{f.line}</td><td><pre>{e(f.snippet)}</pre></td>'
        f'<td class="conf">{e(f.confidence)}</td></tr>'
        for f in items
    )
    open_attr = " open" if sev in ("critical", "high") else ""
    files = " ".join(sorted({f.file for f in items}))
    new_n = sum(1 for f in items if f.is_new) if baseline_active else 0
    new_chip = f'<span class="chip sev-high">{new_n} NEW</span>' if new_n else ""
    return (
        f'<details class="fgroup" data-severity="{sev}" data-category="{e(first.category)}" '
        f'data-files="{e(files)}"{open_attr}><summary><span class="chip sev-{sev}">{sev.upper()}</span>'
        f'<span class="rule">{e(rid)}</span><b>{e(" / ".join(group_titles(items)))}</b>{new_chip}'
        f'<span class="count">&times;{len(items)}</span></summary>'
        f'<div class="gbody"><p><b>Why it matters:</b> {e(first.explanation)}</p>'
        f"<p><b>Recommendation:</b> {e(first.recommendation)}</p>"
        f'<p><button class="copybtn" type="button" data-fix="{e(first.recommendation)}">Copy fix</button></p>'
        f'<table class="occ"><tr><th>Location</th><th>Snippet</th><th>Confidence</th></tr>{rows}</table></div></details>'
    )


_FILTER_SCRIPT = """<script>
(function(){
var groups=[].slice.call(document.querySelectorAll('details.fgroup'));
var sev='all';
function apply(){
  var fel=document.getElementById('ffile'), cel=document.getElementById('fcat'), sel=document.getElementById('fsearch');
  var file=fel?fel.value:'', cat=cel?cel.value:'', q=sel?sel.value.toLowerCase():'';
  var visible=0;
  groups.forEach(function(d){
    var files=' '+d.getAttribute('data-files')+' ';
    var ok=(sev==='all'||d.getAttribute('data-severity')===sev)
      &&(!file||files.indexOf(' '+file+' ')>=0)
      &&(!cat||d.getAttribute('data-category')===cat)
      &&(!q||d.textContent.toLowerCase().indexOf(q)>=0);
    d.style.display=ok?'':'none';
    if(ok)visible++;
  });
  var nm=document.getElementById('fnomatch');
  if(nm)nm.style.display=visible?'none':'';
  [].slice.call(document.querySelectorAll('h3.fsev')).forEach(function(h){
    var n=h.nextElementSibling, any=false;
    while(n&&n.tagName!=='H3'){if(n.tagName==='DETAILS'&&n.style.display!=='none')any=true;n=n.nextElementSibling;}
    h.style.display=any?'':'none';
  });
}
document.querySelectorAll('.fchip').forEach(function(ch){
  ch.addEventListener('click',function(){
    document.querySelectorAll('.fchip').forEach(function(x){x.classList.remove('on')});
    ch.classList.add('on');sev=ch.getAttribute('data-sev');apply();
  });
});
['ffile','fcat'].forEach(function(id){var el=document.getElementById(id);if(el)el.addEventListener('change',apply)});
var si=document.getElementById('fsearch');if(si)si.addEventListener('input',apply);
document.querySelectorAll('.copybtn').forEach(function(b){
  b.addEventListener('click',function(){
    function done(){var t=b.textContent;b.textContent='Copied';setTimeout(function(){b.textContent=t},1500)}
    if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(b.getAttribute('data-fix')).then(done,function(){})}
  });
});
})();
</script>"""


def _filters_html(r: ScanResult) -> str:
    e = html.escape
    counts = severity_counts(r.findings)
    chips = ['<span class="fchip on" data-sev="all">All</span>']
    chips += [f'<span class="fchip sev-{s}" data-sev="{s}">{counts[s]} {s}</span>' for s in SEVERITIES if counts[s]]
    files = sorted({f.file for f in r.findings})
    cats = sorted({f.category for f in r.findings})
    file_opts = "".join(f'<option value="{e(f)}">{e(f)}</option>' for f in files)
    cat_opts = "".join(f'<option value="{e(ct)}">{e(ct)}</option>' for ct in cats)
    return (
        '<div class="filters" id="filters">'
        + "".join(chips)
        + f'<select id="ffile" aria-label="Filter by file"><option value="">All files</option>{file_opts}</select>'
        + f'<select id="fcat" aria-label="Filter by category"><option value="">All categories</option>{cat_opts}</select>'
        + '<input id="fsearch" type="search" placeholder="Search findings..." aria-label="Search findings">'
        + '</div><p class="empty" id="fnomatch" style="display:none">No findings match the current filters.</p>'
    )


def _dataflow_svg(r: ScanResult) -> str:
    e = html.escape
    if not r.third_parties:
        return ""
    parties = sorted(r.third_parties, key=lambda t: -t.count)[:12]
    row_h = 42
    height = max(120, len(parties) * row_h + 24)
    mid = height / 2
    top_count = max(t.count for t in parties) or 1
    parts = [
        f'<svg viewBox="0 0 640 {height}" width="100%" role="img" aria-label="Data flow diagram">',
        f'<rect x="8" y="{mid - 17:.0f}" width="112" height="34" rx="7" class="node"/>',
        f'<text x="64" y="{mid + 4:.0f}" text-anchor="middle" class="nlabel">Your code</text>',
    ]
    for i, t in enumerate(parties):
        y = 32 + i * row_h
        stroke = "var(--critical)" if t.insecure else "var(--low)"
        dash = ' stroke-dasharray="5 4"' if t.insecure else ""
        width = 1 + 3 * t.count / top_count
        label = t.service if t.service != "unknown service" else t.domain
        parts.append(
            f'<path d="M120 {mid:.0f} C 290 {mid:.0f}, 300 {y}, 452 {y}" fill="none" '
            f'stroke="{stroke}" stroke-width="{width:.1f}"{dash}/>'
        )
        parts.append(f'<rect x="452" y="{y - 15}" width="180" height="30" rx="7" class="node"/>')
        parts.append(f'<text x="542" y="{y + 4}" text-anchor="middle" class="nlabel">{e(label[:26])}</text>')
        parts.append(f'<text x="446" y="{y - 20}" text-anchor="end" class="slabel">{e(t.domain[:36])}</text>')
    parts.append("</svg>")
    return "<h2>Data Flow</h2>" + "".join(parts)


def _checklist_html(r: ScanResult) -> str:
    e = html.escape
    items = privacy_checklist(r)
    if not items:
        return ""
    lis = "".join(f"<li>{e(i)}</li>" for i in items)
    return (
        f'<h2>Privacy-Policy Checklist</h2><ul class="check">{lis}</ul>'
        '<p class="recv">Generated from what this scan detected. A checklist, not legal advice.</p>'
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
            groups.append(f'<h3 class="fsev sev-{sev}">{sev.upper()} &middot; {counts[sev]}</h3>')
        groups.append(_group_html(sev, rid, items, baseline_active=r.baseline_active))
    if r.files_scanned:
        clean = '<div class="clean"><span aria-hidden="true">&#10003;</span> No privacy findings. Nice work.</div>'
    else:
        clean = '<p class="empty">Nothing was scanned.</p>'
    findings_html = "".join(groups) or clean

    history_html = ""
    if r.prev_score is not None and r.score is not None and r.prev_when:
        delta = r.score - r.prev_score
        history_html = (
            f'<p class="meta">{delta:+d} since your last scan ({e(r.prev_when)}).</p>'
            if delta
            else f'<p class="meta">No change since your last scan ({e(r.prev_when)}).</p>'
        )
    actions = top_actions(r.findings, r.score)
    if actions:
        action_items = "".join(
            f'<li><span class="rule">[{e(a["rule_id"])}]</span> {e(a["title"])}'
            f" — <b>recover +{a['recovered']} points</b></li>"
            for a in actions
        )
        path_line = path_to_next_grade(r.findings, r.score)
        path_html = f'<p class="path">{e(path_line)}</p>' if path_line else ""
        actions_html = f'<div class="actions"><h3>Fix these first</h3><ol>{action_items}</ol>{path_html}</div>'
    else:
        actions_html = ""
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
{stack_html}{chips}<p class="verdict">{e(verdict(r))}</p>{history_html}{actions_html}</div></section>
{warn_html}<h2>Data Inventory</h2>{inv_html or f'<div class="bars">{inv}</div>'}
<h2>Third-Party Sharing</h2>{_third_party_html(r)}
{_dataflow_svg(r)}
<h2>Findings</h2>{_filters_html(r) if r.findings else ""}{findings_html}
{_checklist_html(r)}
<footer><p>Generated by Stoolie v{__version__} &middot; Faizan Ahmed</p>
<p>The score is a simple heuristic, not legal advice or a compliance certification.</p></footer>
{_FILTER_SCRIPT if r.findings else ""}
</main></body></html>
"""


def render_markdown(r: ScanResult, summary_only: bool = False) -> str:
    """Markdown report: the summary content, plus findings and the policy checklist."""
    counts = severity_counts(r.findings)
    score_text = "not scored" if r.score is None else f"{r.score}/100"
    lines = [
        f"## Stoolie {'summary' if summary_only else 'Privacy Report'} — {r.target}",
        "",
        f"**Privacy Grade: {r.grade}** ({score_text}) · {r.files_scanned} files · scanned {r.started_at}",
        "",
        verdict(r),
    ]
    if r.prev_score is not None and r.score is not None and r.prev_when:
        delta = r.score - r.prev_score
        lines.append(
            f"{delta:+d} since the last scan ({r.prev_when})."
            if delta
            else f"No change since the last scan ({r.prev_when})."
        )
    if r.baseline_active:
        new_n = sum(1 for f in r.findings if f.is_new)
        lines.append(f"Baseline active: {new_n} new finding(s), {len(r.findings) - new_n} already known.")
    lines += ["", "### Findings by severity", ""]
    lines += [f"- {s.capitalize()}: {counts[s]}" for s in SEVERITIES]
    actions = top_actions(r.findings, r.score)
    if actions:
        lines += ["", "### Fix these first", ""]
        lines += [
            f"{i}. **[{a['rule_id']}]** {a['title']} — recover +{a['recovered']} points"
            for i, a in enumerate(actions, 1)
        ]
        nxt = path_to_next_grade(r.findings, r.score)
        if nxt:
            lines += ["", nxt]
    if not summary_only and r.findings:
        lines += ["", "### Findings", ""]
        for (sev, rid), items in by_rule(r.findings):
            first = items[0]
            new_tag = ""
            if r.baseline_active:
                new_n = sum(1 for f in items if f.is_new)
                new_tag = f" · {new_n} NEW" if new_n else ""
            lines.append(f"- **[{rid}]** ({sev} ×{len(items)}{new_tag}) {first.title} — {first.file}:{first.line}")
    if not summary_only:
        check_items = privacy_checklist(r)
        if check_items:
            lines += ["", "### Privacy-policy checklist", ""]
            lines += [f"- [ ] {i}" for i in check_items]
            lines += ["", "_Generated from what this scan detected. A checklist, not legal advice._"]
    lines += [
        "",
        "---",
        f"Generated by Stoolie v{__version__}. A heuristic scan, not legal advice or certification.",
    ]
    return "\n".join(lines) + "\n"


def render(
    r: ScanResult,
    fmt: str,
    color: bool = False,
    verbose: bool = False,
    ascii_only: bool = False,
    exit_note: str | None = None,
    target_arg: str | None = None,
    summary: bool = False,
) -> str:
    if fmt == "json":
        return render_json(r)
    if fmt == "html":
        return render_html(r)
    if fmt == "markdown":
        return render_markdown(r, summary_only=summary)
    if fmt == "sarif":
        from .sarif import render_sarif

        return render_sarif(r)
    if summary:
        from .terminal import render_summary

        return render_summary(r, color=color, ascii_only=ascii_only, target_arg=target_arg)
    return render_terminal(
        r, color=color, verbose=verbose, ascii_only=ascii_only, exit_note=exit_note, target_arg=target_arg
    )
