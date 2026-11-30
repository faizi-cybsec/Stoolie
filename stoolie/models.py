"""Plain data containers shared across Stoolie."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

# Control and bidirectional-override characters that could rewrite terminal output.
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def strip_control(text: str) -> str:
    """Replace characters that are unsafe to print with a space."""
    return CONTROL_RE.sub(" ", text)


SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# The five buckets shown in the Data Inventory.
DATA_CATEGORIES = (
    "Contact data",
    "Financial data",
    "Location",
    "Device & identifiers",
    "Behavioural/analytics",
)


@dataclass
class Finding:
    """One privacy finding at a specific file and line."""

    rule_id: str
    title: str
    category: str  # pii | tracker | flow | collect | log
    severity: str  # critical | high | medium | low
    confidence: str  # high | medium | low
    file: str
    line: int
    snippet: str
    explanation: str
    recommendation: str
    data_category: str | None = None  # one of DATA_CATEGORIES, used by the inventory
    fingerprint: str = ""
    is_new: bool = False  # True when a baseline is active and this finding is not in it

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ThirdParty:
    """An external domain the code talks to."""

    domain: str
    service: str  # known service name or "unknown service"
    company: str | None
    count: int
    files: list[str] = field(default_factory=list)
    insecure: bool = False  # True if any reference uses plain http://

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    """Everything a report needs."""

    target: str
    files_scanned: int
    duration: float
    started_at: str
    findings: list[Finding]
    third_parties: list[ThirdParty]
    inventory: dict[str, int]
    score: int | None  # None when no file was scanned
    grade: str  # "N/A" when no file was scanned
    files_skipped: int = 0
    skip_reasons: dict[str, int] = field(default_factory=dict)
    scan_warnings: list[str] = field(default_factory=list)
    scan_complete: bool = True
    files_ignored: int = 0  # files and folders excluded by .stoolieignore
    findings_suppressed: int = 0  # findings hidden by inline comments
    baseline_active: bool = False  # findings were compared against a saved baseline
    prev_score: int | None = None  # score of the previous scan of this target, if known
    prev_grade: str | None = None
    prev_when: str | None = None  # display date of the previous scan, e.g. "28 Nov 2026"
