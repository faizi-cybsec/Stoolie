"""Regular expressions and validators used by the detectors.

Everything here is plain ``re`` and arithmetic: no third-party packages.
"""

from __future__ import annotations

import ipaddress
import re

# --------------------------------------------------------------------- email
EMAIL_RE = re.compile(r"(?<![\w.%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![\w-])")
PLACEHOLDER_DOMAINS = {
    "example.com",
    "example.org",
    "example.net",
    "test.com",
    "domain.com",
    "email.com",
    "yourdomain.com",
    "yourcompany.com",
    "company.com",
    "localhost",
}
PERSONAL_EMAIL_DOMAINS = {
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "hotmail.com",
    "outlook.com",
    "live.com",
    "icloud.com",
    "me.com",
    "protonmail.com",
    "proton.me",
    "aol.com",
    "msn.com",
    "mail.com",
    "yandex.com",
    "gmx.com",
}
# "logo@2x.png" is an image name, not an email address.
FILE_EXT_TLDS = {"png", "jpg", "jpeg", "gif", "svg", "webp", "css", "js", "ico", "woff", "woff2"}
SKIP_EMAIL_LOCALS = {"git", "noreply", "no-reply", "donotreply"}

# --------------------------------------------------------------------- phone
PHONE_PATTERNS = [
    re.compile(r"(?<![\w.])03\d{2}[-\s]?\d{7}(?!\d)"),  # Pakistani mobile 03XX-XXXXXXX
    re.compile(r"(?<!\w)\+92[\s-]?3\d{2}[\s-]?\d{7}(?!\d)"),  # +92 3XX XXXXXXX
    re.compile(r"(?<![\w.])\+[1-9]\d{0,2}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}(?!\d)"),  # international
]

# ---------------------------------------------------------------- card / IDs
CARD_RE = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])")
CNIC_RE = re.compile(r"(?<![\d-])\d{5}-\d{7}-\d(?![\d-])")


def luhn_ok(number: str) -> bool:
    """Return True if the digits in ``number`` pass the Luhn checksum."""
    digits = [int(c) for c in number if c.isdigit()]
    if len(digits) < 12:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def card_brand(digits: str) -> str | None:
    """Return the card network if the prefix and length are a real issuer range."""
    n = len(digits)
    if digits[0] == "4" and n in (13, 16, 19):
        return "Visa"
    if n == 16 and (51 <= int(digits[:2]) <= 55 or 2221 <= int(digits[:4]) <= 2720):
        return "Mastercard"
    if n == 15 and digits[:2] in ("34", "37"):
        return "American Express"
    if n == 16 and (digits[:4] == "6011" or digits[:2] == "65" or 644 <= int(digits[:3]) <= 649):
        return "Discover"
    if 16 <= n <= 19 and 3528 <= int(digits[:4]) <= 3589:
        return "JCB"
    return None


def is_card_number(candidate: str) -> str | None:
    """Return the brand name if ``candidate`` is a Luhn-valid card number, else None.

    Requiring a real issuer prefix and length on top of Luhn keeps timestamps and
    random long numbers from being reported as cards.
    """
    digits = re.sub(r"\D", "", candidate)
    if len(digits) < 13 or len(set(digits)) == 1:
        return None
    brand = card_brand(digits)
    if brand and luhn_ok(digits):
        return brand
    return None


# --------------------------------------------------------------------- IBAN
IBAN_LENGTHS = {
    "PK": 24,
    "GB": 22,
    "DE": 22,
    "FR": 27,
    "ES": 24,
    "IT": 27,
    "NL": 18,
    "AE": 23,
    "SA": 24,
    "TR": 26,
    "BE": 16,
    "CH": 21,
    "IE": 22,
    "AT": 20,
    "PT": 25,
    "SE": 24,
    "NO": 15,
    "DK": 18,
    "PL": 28,
    "FI": 18,
    "GR": 27,
    "LU": 20,
    "QA": 29,
    "KW": 30,
    "BH": 22,
    "JO": 30,
    "EG": 29,
}
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b|\b[A-Z]{2}\d{2}(?: [A-Z0-9]{4}){2,7}(?: [A-Z0-9]{1,4})?\b")


def iban_ok(candidate: str) -> bool:
    """Validate length per country and the mod-97 checksum."""
    s = candidate.replace(" ", "").upper()
    if IBAN_LENGTHS.get(s[:2]) != len(s):
        return False
    rearranged = s[4:] + s[:4]
    numeric = "".join(str(int(c, 36)) for c in rearranged)
    return int(numeric) % 97 == 1


# ----------------------------------------------------------------------- IP
IP_RE = re.compile(
    r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])"
)
# "version 1.2.3.4", "==1.2.3.4", "v1.2.3.4" are version numbers, not addresses.
VERSION_PREFIX_RE = re.compile(
    r"""(?ix)(?:\b(?:version|ver|release|build|rev|oid)\b["']?\s*[:=]?\s*["']?|(?:==|>=|<=|~=|\^|~)\s*|\bv)$"""
)
NETMASK_OCTETS = {"0", "128", "192", "224", "240", "248", "252", "254", "255"}


def classify_ip(ip: str, prefix: str) -> str | None:
    """Return 'public' or 'private' for a reportable address, else None."""
    if VERSION_PREFIX_RE.search(prefix):
        return None
    octets = ip.split(".")
    if all(o in NETMASK_OCTETS for o in octets) or octets[0] == "0":
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_reserved:
        return None
    return "private" if addr.is_private else "public"


# --------------------------------------------------------------------- GPS
GPS_PAIR_RE = re.compile(r"(?<![\w.])([-+]?\d{1,2}\.\d{4,})\s*,\s*([-+]?\d{1,3}\.\d{4,})(?![\w.])")
GPS_KEYED_RE = re.compile(
    r"""(?ix)\blat(?:itude)?["']?\s*[:=]\s*(-?\d{1,2}\.\d{3,})[^0-9-]{1,25}
        (?:lng|lon|long|longitude)["']?\s*[:=]\s*(-?\d{1,3}\.\d{3,})"""
)


# Number pairs inside vector graphics are drawing coordinates, not locations.
GRAPHICS_CTX_RE = re.compile(
    r"""(?i)<(?:svg|path|polygon|polyline)\b|\bsvg\w*\s*[:=]|\bpoints\s*=|\bviewBox\b|\sd=["']"""
)


def gps_in_range(lat: str, lon: str) -> bool:
    try:
        return abs(float(lat)) <= 90 and abs(float(lon)) <= 180
    except ValueError:
        return False


# --------------------------------------------------------------- birth date
DOB_RE = re.compile(
    r"""(?ix)\b(?:dob|date_?of_?birth|birth_?date|birthday|birth)\b["']?\s*[:=]\s*["']?
        (\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4})"""
)
DOB_CALL_RE = re.compile(
    r"""(?ix)\b(?:dob|date_?of_?birth|birth_?date|birthday)\b["']?\s*[:=]\s*
        (?:\w+\.)?(?:date|datetime)\(\s*(\d{4})"""
)
