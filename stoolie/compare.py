"""Before/after comparison of two Stoolie JSON reports (`stoolie diff`)."""

from __future__ import annotations

from collections import Counter


def _key(f: dict) -> str:
    """Stable identity of a finding across reports: fingerprint, else rule|file|line."""
    return f.get("fingerprint") or f"{f.get('rule_id')}|{f.get('file')}|{f.get('line')}"


def diff_reports(old: dict, new: dict) -> dict:
    """Compute the difference between two parsed JSON reports."""
    old_f = {_key(f): f for f in old.get("findings", [])}
    new_f = {_key(f): f for f in new.get("findings", [])}
    added = [new_f[k] for k in new_f.keys() - old_f.keys()]
    resolved = [old_f[k] for k in old_f.keys() - new_f.keys()]
    old_rules = Counter(f.get("rule_id", "?") for f in old.get("findings", []))
    new_rules = Counter(f.get("rule_id", "?") for f in new.get("findings", []))
    rule_changes = {
        rid: (old_rules.get(rid, 0), new_rules.get(rid, 0))
        for rid in sorted(set(old_rules) | set(new_rules))
        if old_rules.get(rid, 0) != new_rules.get(rid, 0)
    }
    return {
        "old_score": old.get("score"),
        "new_score": new.get("score"),
        "old_grade": old.get("grade"),
        "new_grade": new.get("grade"),
        "added": sorted(added, key=lambda f: (f.get("file", ""), f.get("line", 0))),
        "resolved": sorted(resolved, key=lambda f: (f.get("file", ""), f.get("line", 0))),
        "rule_changes": rule_changes,
    }


def render_diff(old: dict, new: dict) -> str:
    """Render :func:`diff_reports` as terminal text."""
    d = diff_reports(old, new)
    lines: list[str] = []
    os_, ns = d["old_score"], d["new_score"]
    if os_ is not None and ns is not None:
        lines.append(f"Score: {os_}/100 (grade {d['old_grade']}) -> {ns}/100 (grade {d['new_grade']}) ({ns - os_:+d})")
    else:
        lines.append(f"Grade: {d['old_grade']} -> {d['new_grade']} (one side was not scored)")
    lines.append(f"New findings: {len(d['added'])} · Resolved findings: {len(d['resolved'])}")
    for label, items in (("NEW", d["added"]), ("RESOLVED", d["resolved"])):
        if items:
            lines.append("")
            lines.append(f"{label} ({len(items)})")
            for f in items:
                lines.append(
                    f"  [{f.get('rule_id', '?')}] {f.get('file', '?')}:{f.get('line', '?')} "
                    f"({f.get('severity', '?')}) {f.get('title', '')}"
                )
    if d["rule_changes"]:
        lines.append("")
        lines.append("PER-RULE CHANGES")
        for rid, (before, after) in d["rule_changes"].items():
            lines.append(f"  {rid}: {before} -> {after} ({after - before:+d})")
    if not d["added"] and not d["resolved"]:
        lines.append("")
        lines.append("No finding changes between the two reports.")
    return "\n".join(lines) + "\n"
