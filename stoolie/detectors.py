"""The five detector groups: pii, tracker, flow, collect and log.

Every detector works on plain text lines. Nothing here executes scanned code.
Public entry point: :func:`analyze_file`.
"""

from __future__ import annotations

import hashlib
import re
from functools import lru_cache
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from . import patterns as P
from .inventory import load_signatures
from .models import Finding, strip_control

DOC_EXTS = {".md", ".rst", ".txt", ".adoc"}
MAX_LINE = 4000  # very long (minified) lines are truncated before regex work

# --------------------------------------------------------------- rule catalog
# rule id -> (title, category, why it matters, recommendation)
CATALOG: dict[str, tuple[str, str, str, str]] = {
    "PII-EMAIL": (
        "Hardcoded email address",
        "pii",
        "Email addresses in source code identify real people and live on in version history, forks and builds.",
        "Move contact details into configuration or environment variables and prefer role addresses (support@) over personal ones.",
    ),
    "PII-PHONE": (
        "Hardcoded phone number",
        "pii",
        "Phone numbers are direct personal identifiers and are easy to harvest from public repositories.",
        "Remove the number from code; load it from configuration, or use obviously fake test data.",
    ),
    "PII-CARD": (
        "Payment card number",
        "pii",
        "A Luhn-valid card number in code may be a real card. Card data in a repository breaks PCI DSS rules and enables fraud.",
        "Delete it and rewrite history if it was real. Use the payment provider's documented test numbers and never store card data yourself.",
    ),
    "PII-CNIC": (
        "Pakistani CNIC number",
        "pii",
        "A CNIC is a national identity number. Exposure enables identity theft and SIM or bank fraud.",
        "Remove it. Use obviously fake test values and store real identity numbers only in an encrypted database.",
    ),
    "PII-IP": (
        "Hardcoded IP address",
        "pii",
        "IP addresses can identify a person or reveal infrastructure. Hardcoded ones also make privacy-preserving changes harder.",
        "Move addresses to configuration. Never commit real user IP addresses.",
    ),
    "PII-GPS": (
        "Hardcoded GPS coordinates",
        "pii",
        "Precise coordinates can pinpoint a home or workplace.",
        "Remove real coordinates from code and test data; use well-known public landmarks if you need sample data.",
    ),
    "PII-IBAN": (
        "IBAN bank account number",
        "pii",
        "A valid IBAN identifies a bank account and can be used in direct-debit fraud.",
        "Remove it. Use the bank's documented sample IBANs for tests.",
    ),
    "PII-DOB": (
        "Date of birth in sample data",
        "pii",
        "Dates of birth are sensitive identifiers; real ones in test data are a leak waiting to happen.",
        "Replace with synthetic data and generate fake test dates instead of copying real records.",
    ),
    "FLOW-HTTP": (
        "Data sent over unencrypted HTTP",
        "flow",
        "Personal data sent over plain http:// can be read or modified by anyone on the network path.",
        "Use https:// for every endpoint and enable HSTS on your own servers.",
    ),
    "COL-FORM-FIELD": (
        "Form collects personal data",
        "collect",
        "This form asks users for personal data. Each field is something you must justify, protect and disclose.",
        "Collect only what you need, explain why next to the field, and describe it in your privacy policy.",
    ),
    "COL-GEO": (
        "Location access",
        "collect",
        "Location is one of the most sensitive data types: it reveals where people live, work and travel.",
        "Ask only when needed, explain why, request coarse location if enough, and do not store or share it by default.",
    ),
    "COL-MEDIA": (
        "Camera or microphone access",
        "collect",
        "Camera and microphone capture can record people and their surroundings.",
        "Request access only after a clear user action, show a recording indicator, and avoid uploading raw media.",
    ),
    "COL-CONTACTS": (
        "Contacts access",
        "collect",
        "A contact list contains personal data about people who never agreed to share it with your app.",
        "Avoid bulk contact access. If required, ask explicitly and process on the device where possible.",
    ),
    "COL-CLIPBOARD": (
        "Clipboard read",
        "collect",
        "Clipboards often contain passwords, tokens or private messages copied from other apps.",
        "Do not read the clipboard unless the user explicitly pastes.",
    ),
    "COL-STORAGE": (
        "User data kept in persistent storage",
        "collect",
        "Data in localStorage, cookies or preferences persists on the device and is readable by any script on the page (XSS) or by other apps.",
        "Store only what is necessary, keep tokens in HttpOnly cookies, and set expiry. Avoid saving personal data client-side.",
    ),
    "COL-ANDROID-PERM": (
        "Sensitive Android permission",
        "collect",
        "This permission gives the app access to sensitive user data, and the Play Store requires you to justify it.",
        "Remove the permission if it is not essential, or request it at runtime only when the feature is used.",
    ),
    "LOG-PII": (
        "Possible personal data written to logs",
        "log",
        "Heuristic match: logs are copied to files, dashboards and third-party tools, so personal data in them spreads widely.",
        "Log opaque IDs instead of emails, tokens, passwords or profile objects, and redact before logging.",
    ),
}
TRACKER_FIX = (
    "Disclose {name} in your privacy policy, load it only after consent, mask sensitive inputs, "
    "or remove it if you do not need it."
)


def _snip(text: str, start: int = 0, limit: int = 100) -> str:
    """Trimmed one-line snippet, at most ``limit`` characters, centred near ``start``."""
    window = text[(0 if start <= 60 else start - 40) : start + 140]
    s = " ".join(window.split())
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _mask(value: str, keep: int = 4) -> str:
    """Replace all but the last ``keep`` digits/letters with ``*`` (keeps separators)."""
    idx = [i for i, c in enumerate(value) if c.isalnum()]
    hide = set(idx[:-keep]) if keep else set(idx)
    return "".join("*" if i in hide else c for i, c in enumerate(value))


def _mask_email(value: str) -> str:
    """Redact the local part of an email address while preserving domain context."""
    _, _, domain = value.rpartition("@")
    return f"***@{domain}"


def _mask_digits(value: str) -> str:
    """Replace every digit in ``value`` with ``*``, preserving punctuation."""
    return re.sub(r"\d", "*", value)


def _apply_redactions(line: str, redactions: list[tuple[int, int, str]]) -> str:
    """Apply replacements, fully starring out any spans that overlap each other."""
    merged: list[tuple[int, int, str]] = []
    for s, e, rep in sorted(redactions, key=lambda x: (x[0], x[1])):
        if merged and s < merged[-1][1]:
            ps, pe, _ = merged[-1]
            end = max(pe, e)
            merged[-1] = (ps, end, "*" * (end - ps))
        else:
            merged.append((s, e, rep))
    out = line
    for s, e, rep in reversed(merged):
        out = out[:s] + rep + out[e:]
    return out


def _make(
    rule: str,
    file: str,
    line: int,
    text: str,
    *,
    severity: str,
    confidence: str,
    data_category: str | None = None,
    title: str | None = None,
    why: str | None = None,
    fix: str | None = None,
    start: int = 0,
    category: str | None = None,
) -> Finding:
    meta = CATALOG.get(rule, ("", category or "pii", "", ""))
    snippet = _snip(strip_control(text), start)
    fp = hashlib.sha256(f"{rule}|{file}|{line}|{snippet}".encode()).hexdigest()[:16]
    return Finding(
        rule_id=rule,
        title=title or meta[0],
        category=category or meta[1],
        severity=severity,
        confidence=confidence,
        file=file,
        line=line,
        snippet=snippet,
        explanation=why or meta[2],
        recommendation=fix or meta[3],
        data_category=data_category,
        fingerprint=fp,
    )


def _overlaps(span: tuple[int, int], used: list[tuple[int, int]]) -> bool:
    return any(span[0] < u[1] and u[0] < span[1] for u in used)


# =========================================================== 1. personal data
def scan_pii_line(raw: str) -> tuple[str, list[tuple[str, int, dict]]]:
    """Find personal data on one line.

    Returns the redacted line plus (rule, start, finding arguments) for each hit.
    """
    line = raw[:MAX_LINE]
    used: list[tuple[int, int]] = []
    redactions: list[tuple[int, int, str]] = []
    pending: list[tuple[str, int, dict]] = []

    for start, end, brand in P.find_cards(line):
        redactions.append((start, end, _mask(line[start:end])))
        pending.append(
            (
                "PII-CARD",
                start,
                {
                    "severity": "critical",
                    "confidence": "high",
                    "data_category": "Financial data",
                    "title": f"{brand} card number (Luhn-valid)",
                },
            )
        )
        used.append((start, end))
        if cvv := P.CVV_RE.match(line, end):  # mask a security code written after the number
            redactions.append((*cvv.span(1), "*" * len(cvv.group(1))))
            used.append(cvv.span(1))
    for m in P.CNIC_RE.finditer(line):
        redactions.append((m.start(), m.end(), _mask(m.group(), 1)))
        pending.append(
            (
                "PII-CNIC",
                m.start(),
                {
                    "severity": "high",
                    "confidence": "high",
                    "data_category": "Device & identifiers",
                },
            )
        )
        used.append(m.span())
    for m in P.IBAN_RE.finditer(line):
        if P.iban_ok(m.group()) and not _overlaps(m.span(), used):
            redactions.append((m.start(), m.end(), _mask(m.group())))
            pending.append(
                (
                    "PII-IBAN",
                    m.start(),
                    {
                        "severity": "high",
                        "confidence": "high",
                        "data_category": "Financial data",
                    },
                )
            )
            used.append(m.span())
    for m in P.EMAIL_RE.finditer(line):
        local, _, domain = m.group().rpartition("@")
        d = domain.lower()
        if (
            any(d == pd or d.endswith("." + pd) for pd in P.PLACEHOLDER_DOMAINS)
            or d.rsplit(".", 1)[-1] in P.FILE_EXT_TLDS
            or local.lower() in P.SKIP_EMAIL_LOCALS
        ):
            continue
        personal = d in P.PERSONAL_EMAIL_DOMAINS
        used.append(m.span())
        redactions.append((m.start(), m.end(), _mask_email(m.group())))
        pending.append(
            (
                "PII-EMAIL",
                m.start(),
                {
                    "severity": "medium" if personal else "low",
                    "confidence": "high" if personal else "medium",
                    "data_category": "Contact data",
                },
            )
        )
    for pat in P.PHONE_PATTERNS:
        for m in pat.finditer(line):
            if _overlaps(m.span(), used):
                continue
            used.append(m.span())
            redactions.append((m.start(), m.end(), _mask(m.group(), 2)))
            pending.append(
                (
                    "PII-PHONE",
                    m.start(),
                    {
                        "severity": "medium",
                        "confidence": "medium",
                        "data_category": "Contact data",
                    },
                )
            )
    for m in P.IP_RE.finditer(line):
        if _overlaps(m.span(), used):
            continue
        kind = P.classify_ip(m.group(), line[max(0, m.start() - 24) : m.start()])
        if kind:
            used.append(m.span())
            redactions.append((m.start(), m.end(), _mask_digits(m.group())))
            pending.append(
                (
                    "PII-IP",
                    m.start(),
                    {
                        "severity": "medium" if kind == "public" else "low",
                        "confidence": "medium",
                        "data_category": "Device & identifiers",
                        "title": f"Hardcoded {kind} IP address",
                    },
                )
            )
    pair_spans: list[tuple[int, int]] = []  # coordinates already reported
    graphics = P.GRAPHICS_CTX_RE.search(line)
    for m in [] if graphics else P.GPS_PAIR_RE.finditer(line):
        lat, lon = m.group(1), m.group(2)
        if P.gps_in_range(lat, lon) and not (lat.lstrip("+-").startswith("0.") and lon.lstrip("+-").startswith("0.")):
            redactions.append((m.start(1), m.end(1), _mask_digits(lat)))
            redactions.append((m.start(2), m.end(2), _mask_digits(lon)))
            pending.append(
                (
                    "PII-GPS",
                    m.start(),
                    {
                        "severity": "medium",
                        "confidence": "medium",
                        "data_category": "Location",
                    },
                )
            )
            pair_spans += [m.span(1), m.span(2)]
    for mk in P.GPS_KEYED_RE.finditer(line):
        if not P.gps_in_range(mk.group(1), mk.group(2)):
            continue
        if all(_overlaps(mk.span(g), pair_spans) for g in (1, 2)):
            continue  # already reported as a pair above
        redactions.append((mk.start(1), mk.end(1), _mask_digits(mk.group(1))))
        redactions.append((mk.start(2), mk.end(2), _mask_digits(mk.group(2))))
        pending.append(
            (
                "PII-GPS",
                mk.start(),
                {
                    "severity": "medium",
                    "confidence": "medium",
                    "data_category": "Location",
                },
            )
        )
    dob_args = {"severity": "medium", "confidence": "medium", "data_category": "Contact data"}
    for md in P.DOB_RE.finditer(line):
        redactions.append((md.start(1), md.end(1), _mask_digits(md.group(1))))
        pending.append(("PII-DOB", md.start(), dob_args))
    for md in P.DOB_CALL_RE.finditer(line):
        end_paren = line.find(")", md.start(1))
        end_idx = end_paren if end_paren != -1 else md.end(1)
        redactions.append((md.start(1), end_idx, _mask_digits(line[md.start(1) : end_idx])))
        pending.append(("PII-DOB", md.start(), dob_args))

    return _apply_redactions(line, redactions), pending


def detect_pii(rel: str, scanned: list[tuple[str, list[tuple[str, int, dict]]]]) -> list[Finding]:
    return [
        _make(rule, rel, n, shown, start=start, **kwargs)
        for n, (shown, pending) in enumerate(scanned, 1)
        for rule, start, kwargs in pending
    ]


# ================================================================ 2. trackers
MANIFESTS = {
    "package.json",
    "requirements.txt",
    "pyproject.toml",
    "pipfile",
    "build.gradle",
    "build.gradle.kts",
    "pubspec.yaml",
    "podfile",
    "go.mod",
    "composer.json",
    "gemfile",
    "cargo.toml",
    "setup.py",
    "setup.cfg",
    "pom.xml",
}
IMPORT_CTX_RE = re.compile(r"\b(import|from|require|use|implementation|api|compile|pod|gem|include)\b", re.I)


@lru_cache(maxsize=1)
def _tracker_index():
    trackers = load_signatures()["trackers"]
    host_map, pkg_map, mark_map = {}, {}, {}
    for t in trackers:
        host_map.update({h.lower(): t for h in t["hosts"]})
        pkg_map.update({p.lower(): t for p in t["packages"]})
        mark_map.update({m: t for m in t["markers"]})

    def alt(keys):
        return "|".join(re.escape(k) for k in sorted(keys, key=len, reverse=True))

    host_re = re.compile(r"(?<![\w-])(?:" + alt(host_map) + r")(?![\w-])", re.I)
    pkg_re = re.compile(r"(?<![\w@/.-])(?:" + alt(pkg_map) + r")(?![\w-])", re.I)
    mark_re = re.compile(alt(mark_map))
    return len(trackers), host_map, pkg_map, mark_map, host_re, pkg_re, mark_re


def _remember(found: dict, tracker: dict, n: int, line: str, start: int, conf: str) -> None:
    """Keep the earliest match per tracker; promote confidence if a stronger match appears later."""
    old = found.get(tracker["id"])
    if old is None:
        found[tracker["id"]] = (tracker, n, line, start, conf)
    elif old[4] == "medium" and conf == "high":
        found[tracker["id"]] = (old[0], old[1], old[2], old[3], "high")


def detect_trackers(rel: str, lines: list[str], shown: list[str] | None = None) -> list[Finding]:
    total, host_map, pkg_map, mark_map, host_re, pkg_re, mark_re = _tracker_index()
    manifest = _base_name(rel) in MANIFESTS
    found: dict[str, tuple[dict, int, str, int, str]] = {}
    for n, raw in enumerate(lines, 1):
        if len(found) == total:
            break
        line = raw[:MAX_LINE]
        for m in host_re.finditer(line):
            t = host_map[m.group().lower()]
            _remember(found, t, n, line, m.start(), "high")
        if manifest or IMPORT_CTX_RE.search(line):
            for m in pkg_re.finditer(line):
                t = pkg_map[m.group().lower()]
                _remember(found, t, n, line, m.start(), "high")
        for m in mark_re.finditer(line):
            t = mark_map[m.group()]
            _remember(found, t, n, line, m.start(), "medium")
    out = []
    for t, n, line, start, conf in found.values():
        why = (
            f"{t['name']} integration detected ({t['company']}). "
            f"Depending on implementation and configuration, it may collect: {t['collects']}."
        )
        if t["replay"]:
            why += " Session-replay tools can record what users see and type, including sensitive form fields."
        out.append(
            _make(
                "TRK-" + t["id"].upper(),
                rel,
                n,
                shown[n - 1] if shown else scan_pii_line(line)[0],
                severity="high" if t["replay"] else "medium",
                confidence=conf,
                data_category="Behavioural/analytics",
                title=f"{t['name']} detected",
                why=why,
                fix=TRACKER_FIX.format(name=t["name"]),
                start=start,
                category="tracker",
            )
        )
    return out


def _base_name(rel: str) -> str:
    return PurePosixPath(rel).name.lower()


# =============================================================== 3. data flows
CALL_CTX_RE = re.compile(
    r"""(?ix)\bfetch\s*\(|\baxios\b|\brequests\.(?:get|post|put|patch|delete|request|head|session)
        |\burllib\w*|\burlopen\b|\bhttp\.client\b|\bhttpx\.|\baiohttp\b|\$\.(?:ajax|post|get)\b
        |\bXMLHttpRequest\b|\bxhr\w*\.open\s*\(|\bHttpClient\b|\bOkHttp\w*|\bURLSession\b|\bcurl\b
        |\bsendBeacon\b|\bWebSocket\b|<form\b[^>]*\baction\s*=|<script\b[^>]*\bsrc\s*=
        |<img\b[^>]*\bsrc\s*=|<iframe\b[^>]*\bsrc\s*="""
)
CONFIG_CTX_RE = re.compile(
    r"(?i)(?:api[_-]?(?:url|base|host|endpoint|root)|base[_-]?url|endpoint|webhook|server[_-]?url|backend[_-]?url)\w*[\"']?\s*[:=]"
)
URL_RE = re.compile(r"""https?://[^\s"'<>)\]}\\,;`]+""", re.I)
ATTR_URL_RE = re.compile(r"""(?i)\b(?:src|action)\s*=\s*["'](//[^"'\s]+)""")
LOCAL_HOST_RE = re.compile(
    r"^(?:localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)|\.(?:local|localhost|internal)$",
    re.I,
)
SKIP_FLOW_DOMAINS = ("example.com", "example.org", "example.net", "w3.org", "schema.org")
FLOW_WINDOW = 5
FLOW_OPEN_TAG_RE = re.compile(r"(?i)<(?:form|script|img|iframe)\b[^>]*$")


def _extract_flow_urls(line: str) -> list[tuple[str, int]]:
    urls = [(m.group().rstrip(".:"), m.start()) for m in URL_RE.finditer(line)]
    urls += [("https:" + m.group(1), m.start(1)) for m in ATTR_URL_RE.finditer(line)]
    return urls


_SUBMIT_FLOW_RE = re.compile(
    r"(?i)\b(?:requests\.(?:post|put|patch)|sendBeacon|\$\.post)\b"
    r"|\bmethod\s*[:=]\s*[\"'](?:POST|PUT|PATCH)[\"']"
    r"|\b(?:data|json|body)\s*[:=]"
)


def _classify_http_flow(context: str, host: str) -> tuple[str, str]:
    """Return (title, explanation) tailored to how the http:// URL is used."""
    low = context.lower()
    if "<form" in low:
        return (
            f"Form submits over unencrypted HTTP to {host}",
            "Form submissions over plain http:// expose entered fields to anyone on the network path.",
        )
    if "<script" in low:
        return (
            f"Third-party script loaded over unencrypted HTTP from {host}",
            "Scripts loaded over plain http:// can be tampered with in transit, allowing an attacker to inject arbitrary code into the page.",
        )
    if "<img" in low or "<iframe" in low:
        return (
            f"External resource loaded over unencrypted HTTP from {host}",
            "External resources loaded over plain http:// leak the page request on the network and can be altered in transit. This alone does not establish that personal data is submitted.",
        )
    if _SUBMIT_FLOW_RE.search(context):
        return (
            f"Data submitted over unencrypted HTTP to {host}",
            "Data submitted over plain http:// can be read or modified by anyone on the network path.",
        )
    return (
        f"API communication over unencrypted HTTP with {host}",
        "Network requests or endpoints configured with plain http:// can be intercepted or modified in transit.",
    )


def detect_flows(rel: str, lines: list[str], shown: list[str] | None = None) -> tuple[list[Finding], list[dict]]:
    findings: list[Finding] = []
    records: list[dict] = []
    recorded: set[tuple[int, str]] = set()
    total = len(lines)

    for idx, raw in enumerate(lines):
        n = idx + 1
        line = raw[:MAX_LINE]
        call = CALL_CTX_RE.search(line)
        open_tag = FLOW_OPEN_TAG_RE.search(line) if not call else None
        cfg = CONFIG_CTX_RE.search(line) if not (call or open_tag) else None
        if not (call or open_tag or cfg):
            continue

        is_call_ctx = bool(call or open_tag)
        # Collect URLs on the current line, and if the call/tag/assignment continues,
        # scan a bounded window of subsequent lines while preserving original line numbers.
        candidate_lines: list[tuple[int, str]] = [(n, line)]
        paren_balance = line.count("(") - line.count(")")
        stripped = line.rstrip()
        continues = bool(open_tag) or paren_balance > 0 or stripped.endswith(("=", ":", ",", "\\", "+"))
        if continues:
            for offset in range(1, FLOW_WINDOW + 1):
                if idx + offset >= total:
                    break
                nxt = lines[idx + offset][:MAX_LINE]
                if not nxt.strip():
                    break
                if CALL_CTX_RE.search(nxt) or CONFIG_CTX_RE.search(nxt):
                    break
                candidate_lines.append((n + offset, nxt))
                paren_balance += nxt.count("(") - nxt.count(")")
                if open_tag and ">" in nxt:
                    break
                if not open_tag and paren_balance <= 0 and not nxt.rstrip().endswith((",", "\\", "+")):
                    break

        flow_context = " ".join(txt for _, txt in candidate_lines)
        for ln_num, ln_text in candidate_lines:
            if "//" not in ln_text:
                continue
            for url, start in _extract_flow_urls(ln_text):
                if (ln_num, url) in recorded:
                    continue
                recorded.add((ln_num, url))
                try:
                    parts = urlsplit(url)
                except ValueError:
                    continue
                host = (parts.hostname or "").lower()
                if (
                    not host
                    or "." not in host
                    or "$" in host
                    or "{" in host
                    or LOCAL_HOST_RE.search(host)
                    or any(host == d or host.endswith("." + d) for d in SKIP_FLOW_DOMAINS)
                ):
                    continue
                insecure = url.lower().startswith("http://")
                records.append({"domain": host, "url": url, "file": rel, "line": ln_num, "insecure": insecure})
                if insecure:
                    title, why = _classify_http_flow(flow_context, host)
                    safe = shown[ln_num - 1] if shown else scan_pii_line(ln_text)[0]
                    findings.append(
                        _make(
                            "FLOW-HTTP",
                            rel,
                            ln_num,
                            safe,
                            severity="high",
                            confidence="high" if is_call_ctx else "medium",
                            start=start,
                            title=title,
                            why=why,
                        )
                    )
    return findings, records


# ========================================================= 4. collection points
FIELD_TAG_RE = re.compile(
    r"(?i)<\s*(?:input|textarea|select|label)\b|<\s*[A-Z]\w*(?:Input|Field|Control|Select)\w*\b|\bTextFormField\b|\bTextField\b|\bInputDecoration\b"
)
ATTR_RE = re.compile(
    r"""(?ix)\b(name|id|placeholder|type|label|aria-label|htmlfor|formcontrolname|controlid|autocomplete|labeltext|hinttext)
        \s*[:=]\s*(?:"([^"]*)"|'([^']*)'|\{\s*["']([^"']*)["']\s*\})"""
)
LABEL_TEXT_RE = re.compile(r"(?i)<label\b[^>]*>\s*([^<]{2,40}?)\s*</label>")

# kind -> (regex on attribute text, severity, data category, human label)
FIELD_KINDS = [
    ("ssn", re.compile(r"(?i)\bssn\b|social[_ -]?security"), "high", "Device & identifiers", "SSN"),
    (
        "cnic",
        re.compile(r"(?i)\bcnic\b|national[_ -]?id|\bnic[_ -]?(?:no|number)\b"),
        "high",
        "Device & identifiers",
        "CNIC / national ID",
    ),
    ("password", re.compile(r"(?i)password|passwd|\bpwd\b|passcode"), "medium", "Device & identifiers", "password"),
    (
        "dob",
        re.compile(r"(?i)\bdob\b|date[_ -]?of[_ -]?birth|birth[_ -]?date|birthday|\bbirth\b"),
        "medium",
        "Contact data",
        "date of birth",
    ),
    ("email", re.compile(r"(?i)e[-_ ]?mail"), "medium", "Contact data", "email address"),
    (
        "phone",
        re.compile(r"(?i)phone|mobile|\btel\b|telephone|contact[_ -]?number"),
        "medium",
        "Contact data",
        "phone number",
    ),
    (
        "address",
        re.compile(r"(?i)address|street|postcode|postal|zip[_ -]?code"),
        "medium",
        "Contact data",
        "postal address",
    ),
    ("location", re.compile(r"(?i)\blocation\b|\bcity\b|latitude|longitude|\bgps\b"), "medium", "Location", "location"),
    (
        "name",
        re.compile(r"(?i)^(?:name|full[_ -]?name|first[_ -]?name|last[_ -]?name|surname|given[_ -]?name)$"),
        "low",
        "Contact data",
        "name",
    ),
]

GEO_RE = re.compile(
    r"navigator\.geolocation|\bgetCurrentPosition\s*\(|\bwatchPosition\s*\(|FusedLocationProviderClient|"
    r"\bLocationManager\b|requestLocationUpdates|CLLocationManager|\bGeolocator\."
)
MEDIA_RE = re.compile(r"\bgetUserMedia\s*\(|\bgetDisplayMedia\s*\(")
CONTACTS_RE = re.compile(r"navigator\.contacts|ContactsContract|CNContactStore|contacts_service|FlutterContacts")
CLIPBOARD_RE = re.compile(
    r"navigator\.clipboard\.read(?:Text)?\s*\(|\bclipboard\.read\s*\(|getPrimaryClip|UIPasteboard\.general\.string"
)

STORE_WRITE_RE = re.compile(
    r"""(?x)
      (?:localStorage|sessionStorage)\s*(?:\.\s*setItem\s*\(|\[["'](?P<bracket>[^"']+)["']\]\s*=(?!=)|\[[^\]]+\]\s*=(?!=)|\.(?P<prop>\w+)\s*=(?!=))
     |document\.cookie\s*=(?!=)
     |\bAsyncStorage\.setItem\s*\(
     |\.putString\s*\(
     |\bUserDefaults\.standard\.set\(
     |\bprefs\.set(?:String|StringList|Int|Bool)\s*\("""
)
QUOTED_RE = re.compile(r"""["'`]([\w.:=\- ]{1,60})["'`]""")
FORKEY_RE = re.compile(r"""forKey\s*:\s*["']([^"']+)["']""")
USER_KEY_RE = re.compile(
    r"(?i)(user|e-?mail|name|phone|mobile|address|dob|birth|token|jwt|password|passwd|profile|session|auth|location|cnic|ssn|account|credential|secret)"
)
STRONG_KEY_RE = re.compile(r"(?i)password|passwd|token|jwt|credential|secret|auth|session")
CONTACT_KEY_RE = re.compile(r"(?i)e-?mail|phone|mobile|address|dob|birth|cnic|ssn|location")

ANDROID_PERMS = {
    "ACCESS_FINE_LOCATION": ("precise location", "medium", "Location"),
    "ACCESS_COARSE_LOCATION": ("approximate location", "medium", "Location"),
    "ACCESS_BACKGROUND_LOCATION": ("background location", "high", "Location"),
    "READ_CONTACTS": ("contacts", "high", "Contact data"),
    "WRITE_CONTACTS": ("contacts (write)", "medium", "Contact data"),
    "GET_ACCOUNTS": ("device accounts", "medium", "Contact data"),
    "CAMERA": ("camera", "high", "Device & identifiers"),
    "RECORD_AUDIO": ("microphone", "high", "Device & identifiers"),
    "READ_EXTERNAL_STORAGE": ("files and photos", "medium", "Device & identifiers"),
    "READ_MEDIA_IMAGES": ("photos", "medium", "Device & identifiers"),
    "READ_MEDIA_VIDEO": ("videos", "medium", "Device & identifiers"),
    "READ_PHONE_STATE": ("phone state and identifiers", "medium", "Device & identifiers"),
    "READ_SMS": ("SMS messages", "high", "Contact data"),
    "RECEIVE_SMS": ("incoming SMS", "high", "Contact data"),
    "READ_CALL_LOG": ("call history", "high", "Contact data"),
}
ANDROID_PERM_RE = re.compile(r"android\.permission\.([A-Z_]+)")


def detect_collection(rel: str, lines: list[str], ext: str = "", shown: list[str] | None = None) -> list[Finding]:
    if shown is None:
        shown = [scan_pii_line(ln)[0] for ln in lines]
    out: list[Finding] = []
    if ext in DOC_EXTS:
        return out
    for n, raw in enumerate(lines, 1):
        line = raw[:MAX_LINE]

        # -- form fields (single-line or bounded multiline tag)
        tag_m = FIELD_TAG_RE.search(line)
        if tag_m:
            tag_text = line
            safe_tag = shown[n - 1]
            if ">" not in line[tag_m.start() :]:
                parts = [line]
                for offset in range(1, 8):
                    if (n - 1) + offset >= len(lines):
                        break
                    nxt = lines[(n - 1) + offset][:MAX_LINE]
                    parts.append(nxt.strip())
                    if ">" in nxt:
                        break
                tag_text = " ".join(parts)
                safe_tag = " ".join([shown[n - 1]] + [s.strip() for s in shown[n : n - 1 + len(parts)]])
            seen_kinds: set[str] = set()
            values = [next(g for g in m.groups()[1:] if g is not None) for m in ATTR_RE.finditer(tag_text)]
            values += [m.group(1) for m in LABEL_TEXT_RE.finditer(tag_text)]
            for kind, rx, sev, dcat, label in FIELD_KINDS:
                if kind in seen_kinds or not any(rx.search(v.strip()) for v in values):
                    continue
                seen_kinds.add(kind)
                out.append(
                    _make(
                        "COL-FORM-FIELD",
                        rel,
                        n,
                        safe_tag,
                        severity=sev,
                        confidence="medium",
                        data_category=dcat,
                        title=f"Form field collects {label}",
                    )
                )

        # -- browser / device APIs
        for rx, rule, sev, dcat, title in (
            (GEO_RE, "COL-GEO", "medium", "Location", "Location access requested"),
            (MEDIA_RE, "COL-MEDIA", "high", "Device & identifiers", "Camera/microphone access requested"),
            (CONTACTS_RE, "COL-CONTACTS", "high", "Contact data", "Contacts access requested"),
            (CLIPBOARD_RE, "COL-CLIPBOARD", "medium", "Device & identifiers", "Clipboard contents read"),
        ):
            m = rx.search(line)
            if m:
                out.append(
                    _make(
                        rule,
                        rel,
                        n,
                        shown[n - 1],
                        severity=sev,
                        confidence="high",
                        data_category=dcat,
                        title=title,
                        start=m.start(),
                    )
                )

        # -- persistent storage of user-ish keys
        m = STORE_WRITE_RE.search(line)
        if m:
            rest = line[m.end() :]
            key = m.group("prop") or m.group("bracket") or ""
            fk = FORKEY_RE.search(rest)
            if fk:
                key = fk.group(1)
            elif not key:
                q = QUOTED_RE.search(rest)
                key = q.group(1) if q else ""
            if key and USER_KEY_RE.search(key):
                if STRONG_KEY_RE.search(key):
                    sev, dcat = "medium", "Device & identifiers"
                elif CONTACT_KEY_RE.search(key):
                    sev, dcat = "medium", "Location" if "location" in key.lower() else "Contact data"
                else:
                    sev, dcat = "low", "Contact data"
                out.append(
                    _make(
                        "COL-STORAGE",
                        rel,
                        n,
                        shown[n - 1],
                        severity=sev,
                        confidence="medium",
                        data_category=dcat,
                        start=m.start(),
                        title=f'User data stored under key "{scan_pii_line(key)[0][:40]}"',
                    )
                )

        # -- Android manifest permissions
        if "uses-permission" in line:
            for pm in ANDROID_PERM_RE.finditer(line):
                info = ANDROID_PERMS.get(pm.group(1))
                if info:
                    label, sev, dcat = info
                    out.append(
                        _make(
                            "COL-ANDROID-PERM",
                            rel,
                            n,
                            shown[n - 1],
                            severity=sev,
                            confidence="high",
                            data_category=dcat,
                            start=pm.start(),
                            title=f"Android permission: {label}",
                        )
                    )
    return out


# ============================================================== 5. PII in logs
LOG_CALL_RE = re.compile(
    r"""(?<![\w.])(?:print|println|printf|pprint|debugPrint|NSLog|System\.(?:out|err)\.println|fmt\.Print(?:ln|f)?
        |console\.(?:log|info|debug|warn|error|dir|table)
        |(?:\w+\.)*(?:logging|logger|log|LOGGER|Log|Logger)\.(?:debug|info|warning|warn|error|critical|exception|[divwe])
        |Timber\.\w+)\s*\(""",
    re.X,
)
STRING_TOKEN_RE = re.compile(r"""(?:[fFbBrRuU]{0,2})("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)""")
BRACE_RE = re.compile(r"\$?\{([^{}]*)\}")
IDENT_RE = re.compile(r"[A-Za-z_]\w*")
WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
SENSITIVE_WORDS = {
    "user",
    "users",
    "email",
    "emails",
    "password",
    "passwords",
    "passwd",
    "token",
    "tokens",
    "phone",
    "address",
    "addresses",
    "profile",
    "profiles",
    "secret",
    "secrets",
    "ssn",
    "cnic",
    "credit",
    "dob",
    "card",
    "cards",
    "pwd",
    "mobile",
    "apikey",
    "apikeys",
    "sessionid",
    "username",
    "userid",
    "userdata",
    "userinfo",
    "useremail",
    "emailaddress",
    "phonenumber",
    "cardnumber",
    "creditcard",
    "authtoken",
    "accesstoken",
    "refreshtoken",
}
# All-lowercase compounds such as "userpassword" or "authtoken" have no word boundary to split on.
SENSITIVE_PREFIXES = ("user", "password", "passwd")
SENSITIVE_SUFFIXES = (
    "password",
    "passwords",
    "passwd",
    "token",
    "tokens",
    "email",
    "emails",
    "phone",
    "address",
    "secret",
    "profile",
    "pwd",
    "apikey",
    "sessionid",
)
# "isMobile" or "hasToken" is a true/false flag, not the data itself.
FLAG_WORDS = {"is", "has"}
NOT_SENSITIVE_WORDS = {"userspace", "userland", "microphone", "headphone", "earphone"}
# "user_count" or "cardTotal" describe a number, not the data itself.
AGGREGATE_WORDS = {"count", "counts", "total", "length", "len", "size"}
STRONG_LOG_RE = re.compile(r"(?i)password|passwd|pwd|token|secret|api_?key|session_?id|ssn|cnic|credit|card")


def _is_sensitive_word(word: str) -> bool:
    if word in NOT_SENSITIVE_WORDS:
        return False
    if word in SENSITIVE_WORDS:
        return True
    if word.startswith("user") and word[4:].removeprefix("s") in AGGREGATE_WORDS:
        return False  # "usercount" is a number
    return word.startswith(SENSITIVE_PREFIXES) or word.endswith(SENSITIVE_SUFFIXES)


def _sensitive_identifier(code: str) -> str | None:
    """Return the first identifier with a sensitive word or lowercase compound."""
    for m in IDENT_RE.finditer(code):
        words = [w.lower() for w in WORD_RE.findall(m.group())]
        if not words or words[-1] in AGGREGATE_WORDS or words[0] in FLAG_WORDS:
            continue
        # Adjacent pairs catch "api_key" and "sessionId".
        pairs = [a + b for a, b in zip(words, words[1:], strict=False)]
        if any(map(_is_sensitive_word, words + pairs)):
            return m.group()
    return None


def _outside_literals(args: str) -> str:
    """Keep identifiers and ``{placeholder}`` contents; drop plain string text.

    ``print("Enter your email")`` is a prompt, not a leak, but
    ``print(f"user={user.email}")`` and ``console.log(user)`` are.
    """

    def repl(m: re.Match) -> str:
        inner = m.group(1)[1:-1]
        return " ".join(BRACE_RE.findall(inner)) if "{" in inner else ""

    return STRING_TOKEN_RE.sub(repl, args)


def detect_logs(rel: str, lines: list[str], ext: str = "", shown: list[str] | None = None) -> list[Finding]:
    out: list[Finding] = []
    if ext in DOC_EXTS:
        return out
    for n, raw in enumerate(lines, 1):
        line = raw[:MAX_LINE]
        m = LOG_CALL_RE.search(line)
        if not m:
            continue
        hit = _sensitive_identifier(_outside_literals(line[m.end() :]))
        if not hit:
            continue
        strong = bool(STRONG_LOG_RE.search(hit))
        safe = shown[n - 1] if shown else scan_pii_line(line)[0]
        out.append(
            _make(
                "LOG-PII",
                rel,
                n,
                safe,
                severity="medium" if strong else "low",
                confidence="medium" if strong else "low",
                start=m.start(),
                data_category="Device & identifiers" if strong else "Contact data",
                title=f'Possible personal data in log call ("{hit[:30]}")',
            )
        )
    return out


# ================================================================ orchestration
def analyze_file(rel: str, text: str) -> tuple[list[Finding], list[dict]]:
    """Run every detector on one file. Returns (findings, third-party records)."""
    ext = PurePosixPath(rel).suffix.lower()
    lines = text.splitlines()
    scanned = [scan_pii_line(line) for line in lines]
    shown = [safe for safe, _ in scanned]  # every snippet is built from these redacted lines
    findings: list[Finding] = []
    findings += detect_pii(rel, scanned)
    findings += detect_trackers(rel, lines, shown)
    flow_findings, records = detect_flows(rel, lines, shown)
    findings += flow_findings
    findings += detect_collection(rel, lines, ext, shown)
    findings += detect_logs(rel, lines, ext, shown)
    return findings, records
