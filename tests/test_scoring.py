import pytest
from stoolie.models import Finding
from stoolie.scoring import DEDUCTIONS, compute_score, grade_for


def fnd(sev: str, rule: str | None = None) -> Finding:
    return Finding(rule or f"X-{sev}", "t", "pii", sev, "high", "a.py", 1, "s", "why", "fix")


def test_deduction_weights():
    assert DEDUCTIONS == {"critical": 15, "high": 8, "medium": 4, "low": 1}
    assert compute_score([]) == 100
    assert compute_score([fnd("critical")]) == 85
    assert compute_score([fnd("high")]) == 92
    assert compute_score([fnd("medium")]) == 96
    assert compute_score([fnd("low")]) == 99
    assert compute_score([fnd("critical"), fnd("high"), fnd("medium"), fnd("low")]) == 100 - 28


def test_score_floors_at_zero():
    assert compute_score([fnd("critical", f"R{i}") for i in range(20)]) == 0


def test_each_rule_is_capped():
    assert compute_score([fnd("critical")] * 20) == 100 - 3 * 15


def test_score_deduplicates_identical_fingerprints_only():
    a1 = Finding("X", "t", "pii", "high", "high", "a.py", 1, "s", "why", "fix", fingerprint="fp1")
    a2 = Finding("X", "t", "pii", "high", "high", "a.py", 1, "s", "why", "fix", fingerprint="fp1")
    b1 = Finding("X", "t", "pii", "high", "high", "b.py", 1, "s", "why", "fix", fingerprint="fp2")
    assert compute_score([a1, a2]) == 92
    assert compute_score([a1, b1]) == 84


@pytest.mark.parametrize(
    "score,grade",
    [
        (100, "A"),
        (90, "A"),
        (89, "B"),
        (75, "B"),
        (74, "C"),
        (60, "C"),
        (59, "D"),
        (40, "D"),
        (39, "F"),
        (0, "F"),
    ],
)
def test_grade_boundaries(score, grade):
    assert grade_for(score) == grade
