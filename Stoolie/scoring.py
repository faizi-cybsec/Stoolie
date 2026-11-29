"""Privacy score and grade.

A deliberately simple heuristic: start at 100 and subtract a fixed amount per
finding. It is a quick way to compare two scans of the same project, not a
compliance certification.
"""
from __future__ import annotations

from .models import Finding

DEDUCTIONS = {"critical": 15, "high": 8, "medium": 4, "low": 1}


def compute_score(findings: list[Finding]) -> int:
    """Return an integer score from 0 to 100."""
    score = 100 - sum(DEDUCTIONS.get(f.severity, 0) for f in findings)
    return max(0, score)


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
