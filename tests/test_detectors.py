"""Detector, inventory, scanner and sample-app tests. No network."""

import os
from pathlib import Path

import pytest
from stoolie import patterns as P
from stoolie.detectors import analyze_file
from stoolie.inventory import build_inventory, build_third_parties, load_signatures
from stoolie.models import DATA_CATEGORIES
from stoolie.scanner import scan

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "leaky_app"


def run(code: str, name: str = "app.py"):
    findings, records = analyze_file(name, code)
    return findings, records


def rules(code: str, name: str = "app.py") -> list[str]:
    return [f.rule_id for f in run(code, name)[0]]


# ------------------------------------------------------------------ cards
@pytest.mark.parametrize(
    "number",
    [
        "4242 4242 4242 4242",
        "4111111111111111",
        "5555-5555-5555-4444",
        "378282246310005",
        "6011111111111117",
    ],
)
def test_card_positive(number):
    assert "PII-CARD" in rules(f'card = "{number}"')


@pytest.mark.parametrize(
    "number",
    [
        "4242424242424243",  # 16 digits, fails Luhn
        "1234567890123456",  # fails Luhn
        "1111111111111117",  # passes Luhn but is not a real issuer range
        "0000000000000000",  # all the same digit
        "1700000000000",  # millisecond timestamp
    ],
)
def test_card_negative(number):
    assert "PII-CARD" not in rules(f"x = {number}")


def test_non_luhn_16_digit_is_not_a_card():
    assert P.luhn_ok("4242424242424243") is False
    assert P.is_card_number("4242424242424243") is None


def test_card_snippet_is_masked():
    f = [x for x in run('card = "4242 4242 4242 4242"')[0] if x.rule_id == "PII-CARD"][0]
    assert "4242 4242 4242 4242" not in f.snippet and f.snippet.endswith('4242"')
    assert f.severity == "critical"


# ------------------------------------------------------------------ emails
def test_email_personal_domain_is_medium_high():
    f = [x for x in run('mail = "someone@gmail.com"')[0] if x.rule_id == "PII-EMAIL"][0]
    assert (f.severity, f.confidence) == ("medium", "high")


def test_email_company_domain_is_low():
    f = [x for x in run('mail = "ops@acme-corp.io"')[0] if x.rule_id == "PII-EMAIL"][0]
    assert f.severity == "low"


@pytest.mark.parametrize(
    "text",
    [
        'a = "user@example.com"',
        'a = "user@sub.example.com"',
        'img = "logo@2x.png"',
        'url = "git@github.com:me/repo.git"',
        "@decorator",
        'from = "noreply@acme.io"',
    ],
)
def test_email_negative(text):
    assert "PII-EMAIL" not in rules(text)


# ------------------------------------------------------------------ phones
@pytest.mark.parametrize(
    "phone",
    [
        "+92 300 1234567",
        "0300-1234567",
        "03001234567",
        "+923001234567",
        "+1 415 555 2671",
        "+44 20 7946 0958",
    ],
)
def test_phone_positive(phone):
    assert "PII-PHONE" in rules(f'tel = "{phone}"')


@pytest.mark.parametrize("text", ['v = "1.2.3"', "n = 12345", "x = 0123456", 'p = "0400-1234567"'])
def test_phone_negative(text):
    assert "PII-PHONE" not in rules(text)


# -------------------------------------------------------------------- CNIC
def test_cnic():
    assert "PII-CNIC" in rules('cnic = "35202-1234567-1"')
    assert "PII-CNIC" not in rules('cnic = "3520212345671"')
    assert "PII-CNIC" not in rules('x = "352021-234567-1"')


# --------------------------------------------------------------------- IPs
@pytest.mark.parametrize(
    "line,expected",
    [
        ('server = "8.8.8.8"', True),
        ('host = "192.168.1.10"', True),
        ('host = "127.0.0.1"', False),
        ('host = "0.0.0.0"', False),
        ('version = "1.2.3.4"', False),
        ("requests==2.31.0.1", False),
        ('mask = "255.255.255.0"', False),
        ('"v1.2.3.4"', False),
    ],
)
def test_ip(line, expected):
    assert ("PII-IP" in rules(line)) is expected


def test_public_ip_is_medium_private_is_low():
    pub = [f for f in run('a = "8.8.8.8"')[0] if f.rule_id == "PII-IP"][0]
    priv = [f for f in run('a = "192.168.1.10"')[0] if f.rule_id == "PII-IP"][0]
    assert (pub.severity, priv.severity) == ("medium", "low")


# --------------------------------------------------------------------- GPS
def test_gps():
    assert "PII-GPS" in rules("home = [31.4504, 73.1350]")
    assert "PII-GPS" in rules("lat: 31.4504, lng: 73.1350")
    assert "PII-GPS" not in rules("weights = [0.1234, 0.5678]")
    assert "PII-GPS" not in rules("pair = (95.1234, 10.1234)")  # latitude out of range


# -------------------------------------------------------------------- IBAN
def test_iban():
    assert "PII-IBAN" in rules('iban = "PK36SCBL0000001123456702"')
    assert "PII-IBAN" in rules('iban = "GB82 WEST 1234 5698 7654 32"')
    assert "PII-IBAN" not in rules('iban = "PK36SCBL0000001123456703"')  # bad checksum
    assert "PII-IBAN" not in rules('CONST = "AB12CDEFGHIJKLMNOP"')


# --------------------------------------------------------------------- DOB
@pytest.mark.parametrize(
    "line",
    [
        'dob = "1999-04-12"',
        '{"date_of_birth": "12/04/1999"}',
        "birth_date: 12-04-1999",
        "dob = datetime(1999, 4, 12)",
    ],
)
def test_dob_positive(line):
    assert "PII-DOB" in rules(line)


@pytest.mark.parametrize("line", ['created = "1999-04-12"', "dob = None", 'label = "dob"'])
def test_dob_negative(line):
    assert "PII-DOB" not in rules(line)


def test_docs_are_scanned_for_all_pii():
    text = "mail me at person@gmail.com or 03001234567, card 4242 4242 4242 4242"
    found = rules(text, "README.md")
    assert "PII-EMAIL" in found and "PII-PHONE" in found
    assert "PII-CARD" in found


# ---------------------------------------------------------------- trackers
def test_at_least_sixteen_trackers_shipped():
    names = {t["name"] for t in load_signatures()["trackers"]}
    for expected in [
        "Google Analytics",
        "Google Tag Manager",
        "Meta (Facebook) Pixel",
        "Mixpanel",
        "Amplitude",
        "Hotjar",
        "Microsoft Clarity",
        "FullStory",
        "Sentry",
        "Segment",
        "PostHog",
        "Intercom",
        "Crisp",
        "Firebase Analytics",
        "TikTok Pixel",
        "LinkedIn Insight Tag",
    ]:
        assert expected in names


@pytest.mark.parametrize("tracker", load_signatures()["trackers"], ids=lambda t: t["id"])
def test_every_tracker_is_detected_by_host(tracker):
    host = tracker["hosts"][0]
    found, _ = run(f'<script src="https://{host}/x.js"></script>', "index.html")
    hits = [f for f in found if f.rule_id == "TRK-" + tracker["id"].upper()]
    assert len(hits) == 1
    assert hits[0].severity == ("high" if tracker["replay"] else "medium")


def test_session_replay_tools_are_high():
    for host in ("static.hotjar.com", "clarity.ms", "edge.fullstory.com"):
        found, _ = run(f'<script src="https://{host}/t.js"></script>', "index.html")
        assert any(f.severity == "high" and f.rule_id.startswith("TRK-") for f in found)


def test_tracker_by_package_and_marker():
    assert "TRK-POSTHOG" in rules('"posthog-js": "1.0.0"', "package.json")
    assert "TRK-MIXPANEL" in rules("import mixpanel", "app.py")
    assert "TRK-MIXPANEL" in rules("mixpanel.track('Signup')", "app.py")
    assert "TRK-MIXPANEL" not in rules('word = "mixpanel"', "app.py")  # not an import, not a marker


def test_tracker_reported_once_per_file():
    code = "gtag('a')\ngtag('b')\ngtag('c')"
    assert rules(code, "a.js").count("TRK-GOOGLE-ANALYTICS") == 1


# ------------------------------------------------------------- data flows
def test_http_post_is_high_flow_finding():
    found, records = run('requests.post("http://api.thirdparty.io/save", data=d)')
    flow = [f for f in found if f.rule_id == "FLOW-HTTP"]
    assert flow and flow[0].severity == "high"
    assert records[0]["domain"] == "api.thirdparty.io" and records[0]["insecure"]


def test_https_is_recorded_but_not_flagged():
    found, records = run('fetch("https://api.thirdparty.io/save")', "a.js")
    assert "FLOW-HTTP" not in [f.rule_id for f in found]
    assert records and not records[0]["insecure"]


@pytest.mark.parametrize(
    "line",
    [
        'fetch("http://localhost:3000/api")',
        'requests.get("http://127.0.0.1:8000/x")',
        'fetch("http://192.168.0.5/api")',
        'requests.get("http://example.com/x")',
    ],
)
def test_local_and_placeholder_http_not_flagged(line):
    assert "FLOW-HTTP" not in rules(line)


def test_http_in_form_action_script_and_config():
    form = [f for f in run('<form action="http://pay.shady.io/charge">', "p.html")[0] if f.rule_id == "FLOW-HTTP"][0]
    script = [
        f for f in run('<script src="http://cdn.shady.io/a.js"></script>', "p.html")[0] if f.rule_id == "FLOW-HTTP"
    ][0]
    img = [f for f in run('<img src="http://cdn.shady.io/a.png">', "p.html")[0] if f.rule_id == "FLOW-HTTP"][0]
    api = [f for f in run('API_BASE_URL = "http://api.shady.io/v1"', "config.py")[0] if f.rule_id == "FLOW-HTTP"][0]
    assert "Form submits" in form.title
    assert "script" in script.title.lower() and "tampered" in script.explanation.lower()
    assert "External resource" in img.title and "does not establish" in img.explanation
    assert "API communication" in api.title


def test_multiline_http_flow_preserves_url_line_number():
    code = 'requests.post(\n    "http://api.thirdparty.io/users",\n    json=user_data,\n)\n'
    found, records = run(code, "app.py")
    flow = [f for f in found if f.rule_id == "FLOW-HTTP"]
    assert len(flow) == 1
    assert flow[0].line == 2
    assert records[0]["domain"] == "api.thirdparty.io" and records[0]["line"] == 2


def test_multiline_html_form_field():
    code = '<input\n  type="email"\n  name="user_email"\n>'
    found = [f for f in run(code, "form.html")[0] if f.rule_id == "COL-FORM-FIELD"]
    assert found and found[0].line == 1 and "email" in found[0].title.lower()


def test_tracker_explanation_is_non_absolute():
    found, _ = run('<script src="https://www.googletagmanager.com/gtag/js?id=G-123"></script>', "a.html")
    trk = [f for f in found if f.rule_id == "TRK-GOOGLE-ANALYTICS"][0]
    assert "integration detected" in trk.explanation
    assert "may collect" in trk.explanation
    assert "This data is sent to" not in trk.explanation


def test_plain_link_is_not_a_data_flow():
    assert run('<a href="http://news.example.org/story">read</a>', "p.html")[1] == []


def test_third_party_service_identification():
    _, records = run('<script src="https://cdnjs.cloudflare.com/ajax/libs/x.js"></script>', "a.html")
    tp = build_third_parties(records)
    assert tp[0].service == "Cloudflare CDN"
    _, records = run('fetch("https://api.unknown-vendor.io/v1")', "a.js")
    assert build_third_parties(records)[0].service == "unknown service"


def test_third_party_grouping_counts_and_flags_insecure():
    recs = [
        {"domain": "a.io", "url": "https://a.io/1", "file": "x.js", "insecure": False},
        {"domain": "a.io", "url": "http://a.io/2", "file": "y.js", "insecure": True},
        {"domain": "b.io", "url": "https://b.io/", "file": "x.js", "insecure": False},
    ]
    tps = build_third_parties(recs)
    assert tps[0].domain == "a.io" and tps[0].count == 2 and tps[0].insecure
    assert tps[0].files == ["x.js", "y.js"]


# -------------------------------------------------------------- collection
@pytest.mark.parametrize(
    "html,word",
    [
        ('<input type="email" name="email">', "email"),
        ('<input type="password" name="pw">', "password"),
        ('<input name="phone">', "phone"),
        ('<input name="dob">', "birth"),
        ('<input id="home_address">', "address"),
        ('<input name="cnic">', "CNIC"),
        ('<input name="ssn">', "SSN"),
        ("<label>Date of Birth</label>", "birth"),
        ('<TextField label="Phone number" />', "phone"),
        ('<input name="full_name">', "name"),
    ],
)
def test_form_fields(html, word):
    found = [f for f in run(html, "form.html")[0] if f.rule_id == "COL-FORM-FIELD"]
    assert found and any(word.lower() in f.title.lower() for f in found)


def test_non_personal_inputs_not_flagged():
    for line in ['<meta name="description" content="x">', '<input name="quantity">', '<input type="submit">']:
        assert "COL-FORM-FIELD" not in rules(line, "form.html")


def test_browser_device_apis():
    assert "COL-GEO" in rules("navigator.geolocation.getCurrentPosition(cb)", "a.js")
    assert "COL-MEDIA" in rules("navigator.mediaDevices.getUserMedia({video:true})", "a.js")
    assert "COL-CONTACTS" in rules("const c = await navigator.contacts.select(['name'])", "a.js")
    assert "COL-CLIPBOARD" in rules("const t = await navigator.clipboard.readText()", "a.js")


def test_storage_user_keys_only():
    assert "COL-STORAGE" in rules('localStorage.setItem("user_email", e)', "a.js")
    assert "COL-STORAGE" in rules('localStorage["user_email"] = e', "a.js")
    assert "COL-STORAGE" in rules('sessionStorage.setItem("authToken", t)', "a.js")
    assert "COL-STORAGE" in rules('document.cookie = "session=abc123"', "a.js")
    assert "COL-STORAGE" in rules('prefs.setString("profile_name", n)', "a.dart")
    assert "COL-STORAGE" in rules('UserDefaults.standard.set(x, forKey: "email")', "a.swift")
    assert "COL-STORAGE" not in rules('localStorage.setItem("theme", "dark")', "a.js")
    assert "COL-STORAGE" not in rules('localStorage.getItem("user_email")', "a.js")


def test_android_permissions_one_finding_each():
    manifest = (
        '<uses-permission android:name="android.permission.ACCESS_FINE_LOCATION"/>\n'
        '<uses-permission android:name="android.permission.READ_CONTACTS"/>\n'
        '<uses-permission android:name="android.permission.CAMERA"/>\n'
        '<uses-permission android:name="android.permission.RECORD_AUDIO"/>\n'
        '<uses-permission android:name="android.permission.READ_EXTERNAL_STORAGE"/>\n'
        '<uses-permission android:name="android.permission.INTERNET"/>\n'
    )
    found = [f for f in run(manifest, "AndroidManifest.xml")[0] if f.rule_id == "COL-ANDROID-PERM"]
    assert len(found) == 5
    assert {f.line for f in found} == {1, 2, 3, 4, 5}


# -------------------------------------------------------------------- logs
@pytest.mark.parametrize(
    "line",
    [
        "print(user.email)",
        "console.log(user)",
        'logger.info(f"login by {user.email}")',
        "console.log(password)",
        'logging.debug("token=%s", token)',
        'Log.d("TAG", userProfile.toString())',
    ],
)
def test_log_positive(line):
    assert "LOG-PII" in rules(line, "a.js")


@pytest.mark.parametrize(
    "line",
    [
        'print("Enter your email address")',
        'logging.info("server started")',
        'console.log("done")',
        'print("user prompt:")',
    ],
)
def test_log_negative(line):
    assert "LOG-PII" not in rules(line, "a.js")


def test_log_findings_are_labelled_heuristic_with_lower_confidence():
    f = [x for x in run("console.log(user)", "a.js")[0] if x.rule_id == "LOG-PII"][0]
    assert f.confidence in ("low", "medium") and "Heuristic" in f.explanation
    strong = [x for x in run("console.log(password)", "a.js")[0] if x.rule_id == "LOG-PII"][0]
    assert strong.severity == "medium"


# --------------------------------------------------------------- finding shape
def test_every_finding_has_all_fields_and_short_snippet():
    code = 'card = "4242 4242 4242 4242" ' + "x" * 500
    for f in run(code)[0]:
        assert all(
            [
                f.rule_id,
                f.title,
                f.category,
                f.severity,
                f.confidence,
                f.file,
                f.line,
                f.snippet,
                f.explanation,
                f.recommendation,
            ]
        )
        assert len(f.snippet) <= 100


# ----------------------------------------------------------------- inventory
def test_inventory_has_five_categories_and_counts():
    findings, _ = run(
        'mail = "a@gmail.com"\ncard = "4242 4242 4242 4242"\ngtag("x")\nnavigator.geolocation.getCurrentPosition(cb)',
        "app.js",
    )
    inv = build_inventory(findings)
    assert tuple(inv) == DATA_CATEGORIES
    assert inv["Contact data"] >= 1 and inv["Financial data"] == 1
    assert inv["Location"] == 1 and inv["Behavioural/analytics"] == 1


# ------------------------------------------------- suppression and skip rules
def _write(root: Path, rel: str, text: str = "") -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


CARD_LINE = 'card = "4242 4242 4242 4242"\n'


def test_stoolieignore_skips_paths(tmp_path):
    _write(tmp_path, "keep.py", CARD_LINE)
    _write(tmp_path, "secret.py", CARD_LINE)
    _write(tmp_path, "debug.log", CARD_LINE)
    _write(tmp_path, "fixtures/data.py", CARD_LINE)
    _write(tmp_path, "docs/old/a.py", CARD_LINE)
    _write(tmp_path, ".stoolieignore", "# comment\nsecret.py\n*.log\nfixtures/\ndocs/old/*\n\n")
    res = scan(tmp_path)
    assert {f.file for f in res.findings} == {"keep.py"}


def test_without_stoolieignore_everything_is_scanned(tmp_path):
    _write(tmp_path, "a.py", CARD_LINE)
    _write(tmp_path, "b.log", CARD_LINE)
    assert {f.file for f in scan(tmp_path).findings} == {"a.py", "b.log"}


def test_inline_ignore_suppresses_only_that_line(tmp_path):
    _write(
        tmp_path,
        "a.py",
        'ok = "4242 4242 4242 4242"  # stoolie: ignore\n'
        'bad = "4111 1111 1111 1111"\n'
        'js = "5555 5555 5555 4444"  // stoolie: ignore\n',
    )
    res = scan(tmp_path)
    cards = [f for f in res.findings if f.rule_id == "PII-CARD"]
    assert [f.line for f in cards] == [2]


def test_inline_ignore_also_drops_third_party_record(tmp_path):
    _write(tmp_path, "a.py", 'requests.post("http://x.shady.io/a")  # stoolie: ignore\n')
    res = scan(tmp_path)
    assert res.findings == [] and res.third_parties == []


def test_skip_rules(tmp_path):
    _write(tmp_path, "node_modules/lib/x.js", CARD_LINE)
    _write(tmp_path, "venv/lib/x.py", CARD_LINE)
    _write(tmp_path, "__pycache__/x.py", CARD_LINE)
    _write(tmp_path, "pkg.egg-info/PKG-INFO", CARD_LINE)
    _write(tmp_path, ".git/config", CARD_LINE)
    _write(tmp_path, "package-lock.json", CARD_LINE)
    _write(tmp_path, "app.min.js", CARD_LINE)
    _write(tmp_path, "big.py", CARD_LINE + "#" * 1_100_000)
    (tmp_path / "image.png").write_bytes(b"\x89PNG\x00\x00" + CARD_LINE.encode())
    _write(tmp_path, "real.py", CARD_LINE)
    res = scan(tmp_path)
    assert res.files_scanned == 1
    assert {f.file for f in res.findings} == {"real.py"}
    assert res.files_skipped == 2  # big.py (oversized) + image.png (binary)
    assert res.skip_reasons == {"oversized": 1, "binary": 1}
    assert res.scan_complete is False
    assert any("exceed" in w for w in res.scan_warnings)


def test_symlink_outside_root_is_skipped(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.py"
    secret.write_text(CARD_LINE, encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "ok.py").write_text("print('ok')\n", encoding="utf-8")
    try:
        os.symlink(secret, repo / "leak.py")
    except OSError:
        pytest.skip("symlinks not permitted in this environment")
    res = scan(repo)
    assert res.findings == []
    assert res.skip_reasons.get("symlink_outside_root") == 1
    assert res.scan_complete is False


def test_scan_rejects_non_directory(tmp_path):
    with pytest.raises(NotADirectoryError):
        scan(tmp_path / "missing")


# ------------------------------------------------------------- leaky_app demo
@pytest.fixture(scope="module")
def sample_result():
    return scan(SAMPLE)


def test_sample_planted_issues_found(sample_result):
    by_rule: dict[str, list] = {}
    for f in sample_result.findings:
        by_rule.setdefault(f.rule_id, []).append(f)
    assert len(by_rule["PII-CARD"]) == 1
    assert len(by_rule["PII-EMAIL"]) == 2
    assert len(by_rule["PII-CNIC"]) == 1
    for rule in (
        "TRK-GOOGLE-ANALYTICS",
        "TRK-META-PIXEL",
        "TRK-HOTJAR",
        "FLOW-HTTP",
        "COL-GEO",
        "LOG-PII",
        "COL-STORAGE",
    ):
        assert rule in by_rule, rule
    form_titles = " ".join(f.title.lower() for f in by_rule["COL-FORM-FIELD"])
    for word in ("email", "birth", "address"):
        assert word in form_titles
    assert by_rule["TRK-HOTJAR"][0].severity == "high"


def test_sample_third_parties_and_grade(sample_result):
    domains = {t.domain: t for t in sample_result.third_parties}
    assert domains["collect.shadyads.io"].insecure
    assert domains["collect.shadyads.io"].service == "unknown service"
    assert domains["static.hotjar.com"].service == "Hotjar"
    assert sample_result.grade in ("D", "F")
    assert all(sample_result.inventory[c] > 0 for c in DATA_CATEGORIES)
