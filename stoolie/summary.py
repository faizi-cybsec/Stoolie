"""Presentation helpers shared by the terminal and HTML reports.

Keeping grouping and risk wording in one place means both renderers always agree.
"""

from __future__ import annotations

from .inventory import load_signatures
from .models import SEVERITIES, Finding, ThirdParty, strip_control


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    return {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}


def by_rule(findings: list[Finding]) -> list[tuple[tuple[str, str], list[Finding]]]:
    """Group findings by (severity, rule). Most severe first, then largest group first."""
    groups: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        groups.setdefault((f.severity, f.rule_id), []).append(f)
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return sorted(groups.items(), key=lambda kv: (order[kv[0][0]], -len(kv[1]), kv[0][1]))


def group_titles(items: list[Finding]) -> list[str]:
    """Distinct titles in a rule group, in order. Several means the rule has variants (e.g. form fields)."""
    return list(dict.fromkeys(" ".join(strip_control(f.title).split()) for f in items))


RISK_NOTE = (
    "Risk is a heuristic: plain http or session replay = high; analytics/advertising trackers and "
    "unidentified services = medium; known infrastructure services = low."
)


def classify_third_party(t: ThirdParty) -> tuple[str, str]:
    """Return (what it may receive, risk level) for an external domain."""
    tracker = next((x for x in load_signatures()["trackers"] if x["name"] == t.service), None)
    if tracker:
        receives = tracker.get("collects") or "Visitor activity and device data"
        risk = "high" if tracker.get("replay") else "medium"
    elif t.service == "unknown service":
        receives, risk = "Unknown: review what is sent to this endpoint", "medium"
    else:
        receives, risk = "Whatever the request carries; at minimum the caller's IP address", "low"
    return receives, "high" if t.insecure else risk
