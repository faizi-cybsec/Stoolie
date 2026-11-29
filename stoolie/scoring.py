"""Privacy score and grade.

A deliberately simple heuristic: start at 100 and subtract a fixed amount per
finding. It is a quick way to compare two scans of the same project, not a
compliance certification.
"""

from __future__ import annotations

from .models import Finding

DEDUCTIONS = {"critical": 15, "high": 8, "medium": 4, "low": 1}


# Repeats of one rule stop lowering the score after this many findings.
MAX_PER_RULE = 3


def compute_score(findings: list[Finding]) -> int:
    """Return a score from 0 to 100.

    Identical fingerprints count once, and each rule counts at most ``MAX_PER_RULE``
    times (its most severe findings first).
    """
    seen_fp: set[str] = set()
    per_rule: dict[str, int] = {}
    total_deduction = 0
    for f in sorted(findings, key=lambda f: -DEDUCTIONS.get(f.severity, 0)):
        if f.fingerprint:
            if f.fingerprint in seen_fp:
                continue
            seen_fp.add(f.fingerprint)
        per_rule[f.rule_id] = per_rule.get(f.rule_id, 0) + 1
        if per_rule[f.rule_id] > MAX_PER_RULE:
            continue
        total_deduction += DEDUCTIONS.get(f.severity, 0)
    return max(0, 100 - total_deduction)


def grade_for(score: int) -> str:
    """A >= 90, B >= 75, C >= 60, D >= 40, otherwise F."""
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"
