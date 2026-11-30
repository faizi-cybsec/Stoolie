"""Presentation helpers shared by the terminal and HTML reports.

Keeping grouping and risk wording in one place means both renderers always agree.
"""

from __future__ import annotations

from datetime import datetime
from typing import TypedDict

from .inventory import load_signatures
from .models import SEVERITIES, Finding, ScanResult, ThirdParty, strip_control
from .scoring import compute_score, grade_for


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


# ------------------------------------------------------------------- guidance
# grade -> (score threshold to reach it, the grade above the current one)
NEXT_GRADE = {"F": (40, "D"), "D": (60, "C"), "C": (75, "B"), "B": (90, "A")}


def format_local_time(iso_utc: str) -> str:
    """Render an ISO UTC timestamp as a readable local time, e.g. "30 Nov 2026, 2:16 PM local".

    Falls back to the raw string when it cannot be parsed.
    """
    try:
        dt = datetime.fromisoformat(iso_utc.replace("Z", "+00:00"))
    except ValueError:
        return iso_utc
    if dt.tzinfo is not None:
        dt = dt.astimezone()
    return dt.strftime("%d %b %Y, %I:%M %p") + " local"


def verdict(r: ScanResult) -> str:
    """One plain-language sentence summarising the scan, informant-themed.

    Priority: insecure flows, then critical findings, then outsider count,
    then the biggest data category.
    """
    if not r.files_scanned:
        return "Nothing was scanned, so there is nothing to report."
    counts = severity_counts(r.findings)
    insecure = [t for t in r.third_parties if t.insecure]
    if insecure:
        n = len(r.third_parties)
        who = "one" if len(insecure) == 1 else str(len(insecure))
        return f"Your code is talking to {n} outsider{'s' if n != 1 else ''}, {who} over plain HTTP."
    if counts["critical"]:
        c = counts["critical"]
        return f"Your code has {c} critical finding{'s' if c != 1 else ''} to fix before anything else."
    if r.third_parties:
        n = len(r.third_parties)
        return f"Your code is talking to {n} outsider{'s' if n != 1 else ''}."
    if r.findings:
        top = max(r.inventory.items(), key=lambda kv: kv[1])
        if top[1]:
            return f"Most of what your code touches is {top[0].lower()}."
    return "No privacy findings. Your code is keeping quiet."


class Action(TypedDict):
    """One fix-first entry: a rule group and the score fixing it recovers."""

    rule_id: str
    severity: str
    title: str
    count: int
    recovered: int


def top_actions(findings: list[Finding], score: int | None, limit: int = 3) -> list[Action]:
    """Rule groups ranked by the exact score fixing them would recover.

    Recovered points are computed by re-scoring without the group, so the
    fingerprint dedupe and the per-rule cap are accounted for exactly.
    """
    if score is None:
        return []
    actions: list[Action] = []
    for (sev, rid), items in by_rule(findings):
        rest = [f for f in findings if not (f.severity == sev and f.rule_id == rid)]
        recovered = compute_score(rest) - score
        if recovered > 0:
            actions.append(
                {
                    "rule_id": rid,
                    "severity": sev,
                    "title": group_titles(items)[0],
                    "count": len(items),
                    "recovered": recovered,
                }
            )
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    actions.sort(key=lambda a: (-a["recovered"], rank[a["severity"]], a["rule_id"]))
    return actions[:limit]


def path_to_next_grade(findings: list[Finding], score: int | None) -> str | None:
    """Describe the cheapest set of fixes that reaches the next grade, or None."""
    if score is None:
        return None
    grade = grade_for(score)
    if grade == "A":
        return "Already at the top grade (A)."
    threshold, nxt = NEXT_GRADE[grade]
    needed = threshold - score
    picked: list[str] = []
    gained = 0
    for a in top_actions(findings, score, limit=len(findings) or 1):
        if gained >= needed:
            break
        picked.append(a["rule_id"])
        gained += a["recovered"]
    if not picked:
        return None
    names = ", ".join(picked[:-1]) + (" and " if len(picked) > 1 else "") + picked[-1]
    return f"Fix {names} to move from {grade} to {nxt}."


# ------------------------------------------------------- privacy-policy checklist
_CATEGORY_NOTES = {
    "Contact data": (
        "Contact data (email, phone, postal address): say why you collect it, "
        "how long you keep it, and how a user can have it corrected or deleted."
    ),
    "Financial data": (
        "Financial data: name your payment processor, state that card and account "
        "numbers are handled by them, and confirm you never store them yourself."
    ),
    "Location": (
        "Location data: explain when it is collected, whether it is precise or "
        "approximate, and how the user can turn it off."
    ),
    "Device & identifiers": (
        "Device data and identifiers: disclose what is collected (device IDs, IP "
        "addresses, permissions) and what it is used for."
    ),
    "Behavioural/analytics": (
        "Behaviour and analytics data: list your analytics providers, what they record, and how a user can opt out."
    ),
}


def privacy_checklist(r: ScanResult) -> list[str]:
    """Checklist lines for a privacy policy, generated from what the scan found.

    A starting point for a policy draft, never legal advice.
    """
    items: list[str] = []
    for name, note in _CATEGORY_NOTES.items():
        if r.inventory.get(name, 0) > 0:
            items.append(note)
    from .inventory import load_signatures

    trackers = {t["name"]: t for t in load_signatures()["trackers"]}
    seen: set[str] = set()
    for t in r.third_parties:
        if t.service in trackers and t.service not in seen:
            seen.add(t.service)
            tr = trackers[t.service]
            line = f"{tr['name']} ({tr['company']}): disclose it by name and say what it collects: {tr['collects']}."
            if tr.get("replay"):
                line += " It records sessions: mask form inputs and disclose the recording."
            items.append(line)
    for f in r.findings:
        if f.rule_id.startswith("TRK-") and f.title.endswith(" detected"):
            name = f.title[: -len(" detected")]
            if name in trackers and name not in seen:
                seen.add(name)
                tr = trackers[name]
                items.append(
                    f"{tr['name']} ({tr['company']}): disclose it by name and say what it collects: {tr['collects']}."
                )
    return items
