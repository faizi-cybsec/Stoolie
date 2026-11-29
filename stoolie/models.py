"""Plain data containers shared across Stoolie."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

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
    score: int
    grade: str
    files_skipped: int = 0
    skip_reasons: dict[str, int] = field(default_factory=dict)
    scan_warnings: list[str] = field(default_factory=list)
    scan_complete: bool = True
