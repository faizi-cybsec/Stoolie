"""SARIF 2.1.0 output, so findings can land in GitHub's Security tab."""

from __future__ import annotations

import json

from . import __version__
from .models import ScanResult
from .rules import rule_info

_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"


def render_sarif(r: ScanResult) -> str:
    """Render a scan result as a SARIF 2.1.0 log (JSON text)."""
    rule_ids = sorted({f.rule_id for f in r.findings})
    rules = []
    for rid in rule_ids:
        info = rule_info(rid)
        title = info.title if info else rid
        text = info.risk if info else title
        rules.append(
            {
                "id": rid,
                "name": rid.replace("-", ""),
                "shortDescription": {"text": title},
                "fullDescription": {"text": text},
                "help": {"text": info.fix if info else text},
            }
        )
    results = []
    for f in r.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _LEVELS.get(f.severity, "warning"),
                "message": {"text": f"{f.title}: {f.explanation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(f.line, 1)},
                        }
                    }
                ],
                "partialFingerprints": {"stoolieFingerprint": f.fingerprint or f"{f.rule_id}|{f.file}|{f.line}"},
            }
        )
    doc = {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Stoolie",
                        "version": __version__,
                        "informationUri": "https://github.com/faizi-cybsec/Stoolie",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)
