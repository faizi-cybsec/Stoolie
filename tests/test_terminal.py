import io

from stoolie.cli import main
from stoolie.models import SEVERITIES, Finding
from stoolie.scanner import scan
from stoolie.terminal import render_terminal, stacked_cells
from stoolie.theme import resolve_color, supports_unicode

OFF = {"critical": 0, "high": 0, "medium": 0, "low": 0}


class _Tty(io.StringIO):
    def isatty(self):
        return True


def _many(tmp_path, n=40):
    (tmp_path / "a.py").write_text("".join(f'ip = "10.0.0.{i}"\n' for i in range(n)), encoding="utf-8")
    return scan(tmp_path)


def test_stacked_bar_keeps_every_nonzero_severity_visible():
    cells = stacked_cells({**OFF, "critical": 1, "low": 300}, 40)
    assert cells["critical"] >= 1 and sum(cells.values()) == 40
    assert stacked_cells(OFF, 40) == {}
    mixed = stacked_cells({"critical": 1, "high": 2, "medium": 3, "low": 300}, 40)
    assert all(mixed[s] >= 1 for s in SEVERITIES) and sum(mixed.values()) == 40


def test_color_precedence():
    tty = _Tty()
    assert resolve_color(io.StringIO(), environ={}) is False  # not a tty
    assert resolve_color(io.StringIO(), environ={"FORCE_COLOR": "1"}) is True
    assert resolve_color(io.StringIO(), environ={"FORCE_COLOR": "1", "NO_COLOR": "1"}) is False
    assert resolve_color(io.StringIO(), no_color_flag=True, environ={"FORCE_COLOR": "1"}) is False
    assert resolve_color(tty, environ={"TERM": "dumb"}) is False


def test_supports_unicode_detects_legacy_encodings():
    class S:
        encoding = "cp1252"

    class U:
        encoding = "utf-8"

    assert supports_unicode(S()) is False and supports_unicode(U()) is True


def test_findings_are_grouped_by_rule_with_examples_and_overflow(tmp_path):
    res = _many(tmp_path)
    text = render_terminal(res, width=80)
    assert "×40" in text and "and 37 more" in text
    assert text.count("a.py:") == 3  # three examples only
    assert text.count("Why:") == 1  # explanation printed once per rule
    assert text.count("a.py:") < render_terminal(res, verbose=True, width=80).count("a.py:")
    assert max(len(line) for line in text.splitlines()) <= 100


def test_ascii_mode_has_no_non_ascii_characters(tmp_path):
    text = render_terminal(_many(tmp_path), ascii_only=True, width=80)
    assert text.isascii()


def test_no_color_output_still_labels_severity_with_glyphs(tmp_path):
    text = render_terminal(_many(tmp_path), color=False)
    assert "\033[" not in text
    assert any(g in text for g in "▓▒░█") and "medium" in text.lower()


def test_clean_scan_panel(tmp_path):
    (tmp_path / "ok.py").write_text("print('hi')\n")
    text = render_terminal(scan(tmp_path))
    assert "✓ No privacy findings" in text
    assert "No privacy findings" in render_terminal(scan(tmp_path), ascii_only=True)


def test_untrusted_text_cannot_inject_terminal_escapes(tmp_path):
    res = _many(tmp_path, 1)
    res.findings[0] = Finding(
        "X-1", "t\x1b[2Jitle", "pii", "high", "high", "f\x1b]0;x\x07.py", 1, "s\x1b[31mnip", "w\x1b[0m", "f\x1b[0m"
    )
    assert "\x1b" not in render_terminal(res)


def test_ascii_mode_truncates_long_lines_in_ascii(tmp_path):
    (tmp_path / "a.py").write_text('ip = "10.0.0.1"  # ' + "x" * 200 + "\n", encoding="utf-8")
    text = render_terminal(scan(tmp_path), ascii_only=True, width=80)
    assert "..." in text and text.isascii()


def test_cli_passes_terminal_options_through(tmp_path, capsys):
    (tmp_path / "a.py").write_text("".join(f'ip = "10.0.0.{i}"\n' for i in range(10)), encoding="utf-8")
    assert main(["scan", str(tmp_path), "--ascii", "--verbose"]) == 0
    out = capsys.readouterr().out
    assert out.isascii() and out.count("a.py:") == 10
