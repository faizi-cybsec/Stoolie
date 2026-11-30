import io
import re

from stoolie import __version__, cli
from stoolie.models import ScanResult, ThirdParty
from stoolie.progress import Progress
from stoolie.report import render, render_html
from stoolie.scanner import scan
from stoolie.summary import classify_third_party
from stoolie.terminal import render_terminal

PAGE = (
    '<script src="https://static.hotjar.com/c/hotjar.js"></script>\n'
    '<script src="http://evil.example/x.js"></script>\n'
    '<input type="email" name="email"><input type="date" name="dob">\n'
)


class _Tty(io.StringIO):
    def isatty(self):
        return True


def _site(tmp_path):
    (tmp_path / "index.html").write_text(PAGE, encoding="utf-8")
    (tmp_path / "a.py").write_text("".join(f'ip = "8.8.{i}.8"\n' for i in range(30)), encoding="utf-8")
    return scan(tmp_path)


def test_terminal_header_uses_boot_style_rules(tmp_path):
    lines = render_terminal(_site(tmp_path), width=80).splitlines()
    assert lines[0] == "=" * 80 and lines[2] == "=" * 80
    assert "PRIVACY REPORT" in lines[1]
    assert "Stoolie" in lines[4] and f"v{__version__}" in lines[4]
    target_i = next(i for i, x in enumerate(lines) if x.strip().startswith("Target"))
    assert lines[target_i + 2].strip().startswith("Scanned")
    assert all(len(line) == 80 for line in lines[:3])


def test_snippet_gutter_and_variant_titles(tmp_path):
    text = render_terminal(_site(tmp_path), width=80)
    assert re.search(r"a\.py:\d+\s+│ ", text)
    # group headlines now name the titles directly when there are only a few
    assert "date of birth" in text.lower() and "email" in text.lower()


def test_masked_value_is_bold_when_colour_is_on(tmp_path):
    (tmp_path / "x.py").write_text('e = "someone@gmail.com"\n', encoding="utf-8")
    assert "\033[1m***" in render_terminal(scan(tmp_path), color=True)


def test_footer_has_counts_exit_note_and_next_step(tmp_path):
    text = render_terminal(_site(tmp_path), exit_note="exit code 1: --fail-on high triggered")
    footer = text.split("\n")[-16:]  # spaced layout: the footer block spans more lines
    # the footer no longer repeats the header's file count/time; the exit note stays
    assert any("exit code 1" in x for x in footer)
    assert any("--format html" in x for x in footer)


def test_cli_passes_exit_note_into_report(tmp_path, capsys):
    (tmp_path / "a.py").write_text('c = "4242 4242 4242 4242"\n')
    assert cli.main(["scan", str(tmp_path), "--fail-on", "critical", "--no-color"]) == 1
    assert "exit code 1: --fail-on critical triggered" in capsys.readouterr().out


def test_third_party_risk_levels():
    assert classify_third_party(ThirdParty("static.hotjar.com", "Hotjar", "Contentsquare", 1))[1] == "high"
    assert classify_third_party(ThirdParty("fonts.googleapis.com", "Google Fonts", "Google", 1))[1] == "low"
    assert classify_third_party(ThirdParty("x.example", "unknown service", None, 1))[1] == "medium"
    plain = ThirdParty("fonts.googleapis.com", "Google Fonts", "Google", 1)
    plain.insecure = True
    assert classify_third_party(plain)[1] == "high"


def test_progress_only_draws_on_a_tty_and_erases_itself():
    quiet = io.StringIO()
    Progress(quiet).files(5)
    assert quiet.getvalue() == ""
    tty = _Tty()
    p = Progress(tty, interval=0)
    p.files(1240)
    p.close()
    out = tty.getvalue()
    assert "Scanning... 1,240 files" in out and out.endswith("\r")


def test_scan_reports_progress(tmp_path):
    seen: list[int] = []
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "b.py").write_text("y = 2\n")
    scan(tmp_path, progress=seen.append)
    assert seen == [1, 2]


def test_html_has_ring_sticky_bar_groups_and_bars(tmp_path):
    res = _site(tmp_path)
    page = render_html(res)
    assert 'class="bar"' in page and "position:sticky" in page
    assert "<svg" in page and "stroke-dasharray" in page and f"{res.score} / 100" in page
    assert page.count("<details") >= 3  # one collapsible group per rule
    assert 'class="stack"' in page and 'class="fill"' in page
    # exactly one inline <script> (the finding filters); never an external one
    assert "@media print" in page and page.count("<script") == 1 and "<script src" not in page
    assert "What it may receive" in page and "plain http" in page and "HIGH" in page


def test_html_escapes_hostile_input_everywhere(tmp_path):
    (tmp_path / "a.html").write_text('<script src="http://x.example/"><img src=x onerror=alert(1)>.js"></script>\n')
    res = scan(tmp_path)
    res.target = "<b>t</b>"
    res.scan_warnings = ["<i>w</i>"]
    page = render_html(res)
    for raw in ("<b>t</b>", "<i>w</i>", "<img src=x"):
        assert raw not in page


def test_html_clean_scan_and_unscored(tmp_path):
    (tmp_path / "ok.py").write_text("print(1)\n")
    page = render_html(scan(tmp_path))
    assert "No privacy findings" in page and "stroke-dasharray" in page
    empty = ScanResult(**{**scan(tmp_path).__dict__, "score": None, "grade": "N/A", "files_scanned": 0})
    unscored = render(empty, "html")
    assert "not scored" in unscored and 'class="arc"' not in unscored


def test_clean_html_has_card_neutral_notes_and_one_line_inventory(tmp_path):
    (tmp_path / "ok.py").write_text("print(1)\n")
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01\x02")
    res = scan(tmp_path)
    assert res.scan_complete and res.scan_warnings
    page = render_html(res)
    assert 'class="clean"' in page and "No privacy findings" in page
    assert '<ul class="note">' in page and '<ul class="warn">' not in page
    assert "No personal data detected." in page and 'class="bars"' not in page


def test_incomplete_scan_notes_stay_amber(tmp_path):
    (tmp_path / "ok.py").write_text("print(1)\n")
    res = scan(tmp_path)
    res.scan_complete, res.scan_warnings = False, ["1 file unreadable."]
    assert '<ul class="warn">' in render_html(res)
