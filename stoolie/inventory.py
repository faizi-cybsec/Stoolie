"""Signature loading, the Data Inventory, and Third-Party Sharing extraction."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from .models import DATA_CATEGORIES, Finding, ThirdParty

DATA_FILE = Path(__file__).parent / "data" / "trackers.json"


@lru_cache(maxsize=1)
def load_signatures() -> dict:
    """Load trackers.json (cached)."""
    with open(DATA_FILE, encoding="utf-8") as fh:
        return json.load(fh)


def build_inventory(findings: list[Finding]) -> dict[str, int]:
    """Count findings per data category. All five categories are always present."""
    inventory = {name: 0 for name in DATA_CATEGORIES}
    for f in findings:
        if f.data_category in inventory:
            inventory[f.data_category] += 1
    return inventory


def identify_service(url: str, host: str) -> tuple[str, str | None]:
    """Return (service name, company) for a URL, or ("unknown service", None).

    Trackers are checked first, using the full URL so that entries with a path
    (two Google tag hosts sharing one domain) can be told apart.
    """
    low_url = url.lower()
    sigs = load_signatures()
    for t in sigs["trackers"]:
        for h in t["hosts"]:
            if "/" in h and h in low_url:
                return t["name"], t["company"]
    for t in sigs["trackers"]:
        for h in t["hosts"]:
            if "/" not in h and _host_matches(host, h):
                return t["name"], t["company"]
    # Longest service domain wins (fonts.googleapis.com before googleapis.com).
    best: tuple[int, str, str] | None = None
    for s in sigs["services"]:
        for h in s["hosts"]:
            if _host_matches(host, h) and (best is None or len(h) > best[0]):
                best = (len(h), s["name"], s["company"])
    if best:
        return best[1], best[2]
    return "unknown service", None


def _host_matches(host: str, pattern: str) -> bool:
    return host == pattern or host.endswith("." + pattern)


def build_third_parties(records: list[dict]) -> list[ThirdParty]:
    """Group raw (domain, file, insecure) records into a sorted list."""
    grouped: dict[str, ThirdParty] = {}
    for r in records:
        tp = grouped.get(r["domain"])
        if tp is None:
            service, company = identify_service(r["url"], r["domain"])
            tp = grouped[r["domain"]] = ThirdParty(r["domain"], service, company, 0)
        tp.count += 1
        if r["file"] not in tp.files:
            tp.files.append(r["file"])
        tp.insecure = tp.insecure or r["insecure"]
    return sorted(grouped.values(), key=lambda t: (not t.insecure, -t.count, t.domain))
