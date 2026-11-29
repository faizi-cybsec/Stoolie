"""Regression tests for report safety, ignore handling, accuracy and cloning."""

import shutil
import subprocess

import pytest
from stoolie import cli
from stoolie.report import render
from stoolie.scanner import scan

CARD = "4242 4242 4242 4242"
EMAIL = "real.person@gmail.com"
CNIC = "35202-1234567-1"


def rules(result):
    return {f.rule_id for f in result.findings}


@pytest.mark.parametrize(
    "source",
    [
        f'console.log(user, "{CARD}", "{EMAIL}")',
        f'requests.post("http://api.shop.io/x", data={{"email": "{EMAIL}", "cnic": "{CNIC}"}})',
        f'mixpanel.track("signup", "{EMAIL}")',
        f'localStorage.setItem("userEmail", "{EMAIL}")',
        f'<input name="email" value="{EMAIL}">',
        f'<input\n  name="email"\n  value="{EMAIL}">',
        f'navigator.geolocation.getCurrentPosition(send, "{CARD}")',
        'dob = "1990-01-02"; birthday = "1985-03-04"; console.log(user)',
    ],
)
def test_no_report_contains_raw_values(tmp_path, source):
    (tmp_path / "a.js").write_text(source + "\n")
    result = scan(tmp_path)
    assert result.findings
    for fmt in ("terminal", "json", "html"):
        text = render(result, fmt)
        for raw in (CARD, EMAIL, CNIC, "1990-01-02", "1985-03-04"):
            assert raw not in text


def test_nothing_scanned_gets_no_grade(tmp_path):
    (tmp_path / ".stoolieignore").write_text("*\n")
    (tmp_path / "a.py").write_text(f'c = "{CARD}"\n')
    result = scan(tmp_path)
    assert (result.grade, result.score, result.scan_complete) == ("N/A", None, False)
    for fmt in ("terminal", "json", "html"):
        render(result, fmt)
    assert cli.main(["scan", str(tmp_path), "--fail-on", "high"]) == 2
    assert cli.main(["scan", str(tmp_path), "--no-ignore", "--fail-on", "high"]) == 1


@pytest.mark.parametrize(
    "line, hidden",
    [
        (f'c = "{CARD}"  # stoolie: ignore', True),
        (f'c = "{CARD}"  # stoolie: ignore[PII-CARD]', True),
        (f'c = "{CARD}"  # stoolie: ignore[PII-EMAIL]', False),
        (f'c = "{CARD}"; m = "stoolie: ignore"', False),
        (f'c = "{CARD}"; m = "# stoolie: ignore"', False),
    ],
)
def test_suppression_needs_a_comment(tmp_path, line, hidden):
    (tmp_path / "a.py").write_text(line + "\n")
    result = scan(tmp_path)
    assert ("PII-CARD" not in rules(result)) is hidden
    assert result.findings_suppressed == int(hidden)
    assert "PII-CARD" in rules(scan(tmp_path, use_ignores=False))


def test_terminal_output_strips_control_characters(tmp_path):
    (tmp_path / "a.js").write_text("console.log(user) //\x1b[2J\u202eGRADE A\n", encoding="utf-8")
    text = render(scan(tmp_path), "terminal")
    assert "\x1b" not in text and "\u202e" not in text


def test_docs_and_utf16_are_scanned(tmp_path):
    (tmp_path / "customers.txt").write_text(EMAIL + "\n")
    (tmp_path / "dump.sql").write_text(CARD + "\n", encoding="utf-16")
    assert {"PII-EMAIL", "PII-CARD"} <= rules(scan(tmp_path))


def test_partial_scans_are_reported(tmp_path):
    (tmp_path / "a.js").write_text("x" * 5000 + "\n")
    (tmp_path / "build").mkdir()
    result = scan(tmp_path)
    assert not result.scan_complete
    assert any("build/dist" in w for w in result.scan_warnings)


@pytest.mark.parametrize(
    "line",
    ["print(discard)", "print(card_count)", "log.info(userTotal)", 'OID = "1.3.6.1"', 'svg = "12.3456, 45.6789"'],
)
def test_known_false_positives(tmp_path, line):
    (tmp_path / "a.py").write_text(line + "\n")
    assert not scan(tmp_path).findings


@pytest.mark.parametrize("line", ["print(userEmail)", "log.info(card_number)", "console.log(currentUser)"])
def test_identifier_words_still_match(tmp_path, line):
    (tmp_path / "a.py").write_text(line + "\n")
    assert "LOG-PII" in rules(scan(tmp_path))


def test_repeats_do_not_zero_the_score(tmp_path):
    (tmp_path / "a.py").write_text(f'e = "{EMAIL}"\n' * 30)
    result = scan(tmp_path)
    assert len(result.findings) == 30 and result.score == 88


def test_negative_env_limit_uses_default(monkeypatch):
    monkeypatch.setenv("STOOLIE_MAX_REPO_MB", "-5")
    assert cli._default_max_repo_mb() == cli.DEFAULT_MAX_REPO_MB


@pytest.mark.skipif(not shutil.which("git"), reason="git is not installed")
def test_clone_skips_large_files_and_enforces_limit(tmp_path):
    src = tmp_path / "src"
    src.mkdir()

    def git(*args):
        subprocess.run(["git", "-C", str(src), *args], check=True, capture_output=True)

    git("init", "-q")
    (src / "big.bin").write_bytes(b"x" * 2_000_000)
    (src / "sp ace [1].py").write_text("print('hi')\n")
    git("add", ".")
    git("-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "x")
    git("config", "uploadpack.allowFilter", "true")
    git("config", "uploadpack.allowAnySHA1InWant", "true")

    dest = tmp_path / "dest"
    assert cli._clone(src.as_uri(), str(dest)) == 1
    assert (dest / "sp ace [1].py").is_file()
    assert not (dest / "big.bin").exists()
    with pytest.raises(cli.RepoTooLarge):
        cli._clone(src.as_uri(), str(tmp_path / "limited"), max_bytes=1)


@pytest.mark.parametrize(
    "source",
    [
        'a = "33.684400, 73.047900"; b = {"lat": 31.520400, "lng": 74.358700}',
        'b = {"lat": 31.520400, "lng": 74.358700}; a = "33.684400, 73.047900"',
    ],
)
def test_every_gps_location_is_masked(tmp_path, source):
    (tmp_path / "a.js").write_text(f"console.log(user, {source})\n")
    result = scan(tmp_path)
    assert sum(f.rule_id == "PII-GPS" for f in result.findings) == 2
    for fmt in ("terminal", "json", "html"):
        text = render(result, fmt)
        for raw in ("33.684400", "73.047900", "31.520400", "74.358700"):
            assert raw not in text


def test_one_keyed_location_is_reported_once(tmp_path):
    (tmp_path / "a.py").write_text("home = (lat := 0, 33.684400, 73.047900)\n")
    assert sum(f.rule_id == "PII-GPS" for f in scan(tmp_path).findings) == 1


@pytest.mark.parametrize(
    "name",
    ["userpassword", "usertoken", "userobj", "authtoken", "customeremail", "passwordhash", "USERPASSWORD"],
)
def test_lowercase_compounds_are_flagged(tmp_path, name):
    (tmp_path / "a.js").write_text(f"console.log({name})\n")
    assert "LOG-PII" in rules(scan(tmp_path))


@pytest.mark.parametrize("name", ["usercount", "userscount", "userspace", "microphone", "tokenizer", "discard"])
def test_lowercase_lookalikes_are_not_flagged(tmp_path, name):
    (tmp_path / "a.js").write_text(f"console.log({name})\n")
    assert not scan(tmp_path).findings


@pytest.mark.parametrize(
    "number",
    [
        "4242 4242 4242 4242 123",
        "4242424242424242 123",
        "4242-4242-4242-4242-123",
        "4242 4242 4242 4242 1234",
        "123 4242 4242 4242 4242",
        "4242.4242.4242.4242",
        "4242.4242.4242.4242 123",
        "3782 822463 10005 1234",
        "4242 4242 4242 4242 5555 5555 5555 4444",
    ],
)
def test_cards_next_to_other_digits_are_found_and_masked(tmp_path, number):
    (tmp_path / "a.js").write_text(f'console.log(user, "{number}")\\n')
    result = scan(tmp_path)
    assert "PII-CARD" in rules(result)
    for fmt in ("terminal", "json", "html"):
        text = render(result, fmt)
        assert number not in text
        for part in ("4242 4242", "4242424242", "4242-4242", "4242.4242", "822463", "5555 5555"):
            assert part not in text
    snippet = result.findings[0].snippet
    assert not snippet.endswith(('123")', '1234")'))


@pytest.mark.parametrize("line", ["x = 0.4242424242424242", "v = 4242.4242.4242.4242.4242", "n = 1111 2222 3333"])
def test_non_cards_are_not_reported(tmp_path, line):
    (tmp_path / "a.py").write_text(line + "\\n")
    assert "PII-CARD" not in rules(scan(tmp_path))


@pytest.mark.parametrize(
    "name", ["pwd", "mobile", "apikey", "sessionid", "api_key", "apiKey", "session_id", "userpwd", "myapikey"]
)
def test_more_sensitive_log_names(tmp_path, name):
    (tmp_path / "a.js").write_text(f"console.log({name})\\n")
    assert "LOG-PII" in rules(scan(tmp_path))


@pytest.mark.parametrize("name", ["isMobile", "mobile_count", "key", "session"])
def test_more_log_lookalikes(tmp_path, name):
    (tmp_path / "a.js").write_text(f"console.log({name})\\n")
    assert not scan(tmp_path).findings


@pytest.mark.parametrize(
    "filename, source, hidden",
    [
        ("a.py", 'x = """\\n{card} # stoolie: ignore\\n"""\\n', False),
        ("a.py", "x = '''\\n{card} # stoolie: ignore\\n'''\\n", False),
        ("a.js", "x = `\\n{card} // stoolie: ignore\\n`\\n", False),
        ("a.py", 'x = """\\ntext\\n"""\\nc = "{card}"  # stoolie: ignore\\n', True),
        ("a.py", '# a """ in a comment\\nc = "{card}"  # stoolie: ignore\\n', True),
        ("a.js", '// a ` in a comment\\nc = "{card}" // stoolie: ignore\\n', True),
        ("a.js", '/* a ` here\\n*/\\nc = "{card}" // stoolie: ignore\\n', True),
        ("a.js", 'c = "{card}" /* stoolie: ignore */\n', True),
        ("a.py", 'u = "a`b"\\nc = "{card}"  # stoolie: ignore\\n', True),
    ],
)
def test_markers_inside_multiline_strings_do_not_count(tmp_path, filename, source, hidden):
    (tmp_path / filename).write_text(source.replace("{card}", CARD))
    result = scan(tmp_path)
    assert ("PII-CARD" not in rules(result)) is hidden
