"""The rule registry: one table of rule metadata for detectors and ``stoolie explain``.

``CATALOG`` holds (title, category, why it matters, recommendation) per rule and is
what the detectors build findings from. ``EXAMPLES`` adds a bad/good example pair
per rule for the explain command. Tracker rules (``TRK-*``) are generated from
``stoolie/data/trackers.json`` so the two can never drift apart.
"""

from __future__ import annotations

from dataclasses import dataclass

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

# rule id -> (bad example, good example) for `stoolie explain`
EXAMPLES: dict[str, tuple[str, str]] = {
    "PII-EMAIL": (
        'SUPPORT = "ahmed.personal@gmail.com"  # a real inbox, in git history forever',
        'SUPPORT = os.environ.get("SUPPORT_EMAIL", "support@example.com")  # config, role address',
    ),
    "PII-PHONE": (
        'CEO_PHONE = "+92 300 1234567"  # a real person, harvestable by anyone',
        'CEO_PHONE = os.environ["CEO_PHONE"]  # or a clearly fake test number: +92 300 0000000',
    ),
    "PII-CARD": (
        'TEST_CARD = "4242 4242 4242 4242"  # Luhn-valid: indistinguishable from a real card',
        'TEST_CARD = "4111 1111 1111 1111"  # the provider\'s documented test number, via their sandbox',
    ),
    "PII-CNIC": (
        'USER_CNIC = "35202-1234567-1"  # a national identity number in source control',
        'USER_CNIC = "00000-0000000-0"  # obviously fake fixture value, generated for tests',
    ),
    "PII-IP": (
        'ADMIN_IP = "203.0.113.7"  # a real user or server address, committed',
        'ADMIN_IP = os.environ.get("ADMIN_IP", "127.0.0.1")  # configuration, not code',
    ),
    "PII-GPS": (
        "HOME = (31.4504, 73.1350)  # someone's actual doorstep",
        "SAMPLE = (51.5014, -0.1419)  # Buckingham Palace: a public landmark used as sample data",
    ),
    "PII-IBAN": (
        'PAYOUT_IBAN = "PK36SCBL0000001123456702"  # a real account, usable for direct-debit fraud',
        'PAYOUT_IBAN = "PK00TEST0000000000000000"  # the bank\'s published sample IBAN',
    ),
    "PII-DOB": (
        'TEST_USER = {"dob": "1999-04-12"}  # copied from a real customer record',
        'TEST_USER = {"dob": "2000-01-01"}  # synthetic fixture, generated — not a real person',
    ),
    "FLOW-HTTP": (
        'requests.post("http://api.example.com/signup", data=user)  # readable on any network hop',
        'requests.post("https://api.example.com/signup", data=user)  # encrypted in transit, plus HSTS',
    ),
    "COL-FORM-FIELD": (
        '<input name="dob"><input name="address"><input name="cnic">  # collected "just in case"',
        '<input name="email">  <!-- only what the feature needs, with a note on why next to it -->',
    ),
    "COL-GEO": (
        "navigator.geolocation.watchPosition(log)  # tracks movement continuously, silently",
        "navigator.geolocation.getCurrentPosition(use, err, {enableHighAccuracy: false})  # once, coarse, on tap",
    ),
    "COL-MEDIA": (
        "navigator.mediaDevices.getUserMedia({video: true})  # on page load, before any user action",
        "button.onclick = () => navigator.mediaDevices.getUserMedia({video: true})  # after a clear tap, with an indicator",
    ),
    "COL-CONTACTS": (
        "navigator.contacts.select(['name', 'email'])  # the whole address book, incl. non-users",
        "// ask the user to type the one address they need instead of importing every contact",
    ),
    "COL-CLIPBOARD": (
        "navigator.clipboard.readText().then(send)  # may contain a password copied from another app",
        "// only handle the 'paste' event, i.e. read the clipboard when the user explicitly pastes",
    ),
    "COL-STORAGE": (
        'localStorage.setItem("user_email", email)  # persists, and any script on the page can read it',
        "// keep the session token in an HttpOnly cookie; store nothing personal client-side",
    ),
    "COL-ANDROID-PERM": (
        '<uses-permission android:name="android.permission.READ_SMS"/>  # declared but never used',
        "<!-- only the permissions the shipped feature actually needs, requested at runtime -->",
    ),
    "LOG-PII": (
        'console.log("login", user.email, user.token)  # ends up in log files and dashboards',
        'console.log("login", user.id)  # an opaque ID is enough to trace the event',
    ),
}

_TRACKER_EXAMPLE = (
    '<script src="https://{host}/tracker.js"></script>  <!-- loaded for every visitor, before consent -->',
    "<!-- load {name} only after the user accepts analytics, with form inputs masked -->",
)


@dataclass
class RuleInfo:
    """Everything `stoolie explain` shows about one rule."""

    rule_id: str
    title: str
    category: str
    risk: str
    bad: str
    good: str
    fix: str


def _tracker_info(rule_id: str) -> RuleInfo | None:
    from .inventory import load_signatures

    for t in load_signatures()["trackers"]:
        if "TRK-" + t["id"].upper() == rule_id:
            why = (
                f"{t['name']} integration detected ({t['company']}). "
                f"Depending on implementation and configuration, it may collect: {t['collects']}."
            )
            if t["replay"]:
                why += " Session-replay tools can record what users see and type, including sensitive form fields."
            host = t["hosts"][0] if t["hosts"] else "tracker.example"
            bad, good = _TRACKER_EXAMPLE
            return RuleInfo(
                rule_id=rule_id,
                title=f"{t['name']} detected",
                category="tracker",
                risk=why,
                bad=bad.format(host=host, name=t["name"]),
                good=good.format(host=host, name=t["name"]),
                fix=TRACKER_FIX.format(name=t["name"]),
            )
    return None


def rule_info(rule_id: str) -> RuleInfo | None:
    """Return the registry entry for ``rule_id`` (case-insensitive), or None."""
    rid = rule_id.strip().upper()
    if rid.startswith("TRK-"):
        return _tracker_info(rid)
    meta = CATALOG.get(rid)
    if meta is None:
        return None
    bad, good = EXAMPLES.get(rid, ("", ""))
    return RuleInfo(rule_id=rid, title=meta[0], category=meta[1], risk=meta[2], bad=bad, good=good, fix=meta[3])


def all_rule_ids() -> list[str]:
    """Every rule id the detectors can emit, sorted."""
    from .inventory import load_signatures

    ids = list(CATALOG)
    ids += ["TRK-" + t["id"].upper() for t in load_signatures()["trackers"]]
    return sorted(ids)
