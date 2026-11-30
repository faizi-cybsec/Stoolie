"""Tests for the 1.1.0 features: guidance, baseline, history, diff, badge,
markdown/SARIF formats, explain, interactive helpers, OSC 8 links, HTML extras."""

import json
from pathlib import Path

import pytest
from stoolie.badge import badge_svg
from stoolie.cli import main
from stoolie.compare import diff_reports
from stoolie.interactive import comment_syntax_for, ignore_file, run_interactive, suppress_line
from stoolie.models import Finding
from stoolie.report import render, render_html, render_json
from stoolie.scanner import scan
from stoolie.scoring import compute_score
from stoolie.summary import format_local_time, path_to_next_grade, top_actions, verdict
from stoolie.terminal import render_terminal

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "leaky_app"
CARD = 'card = "4242 4242 4242 4242"\n'
EMAIL = 'email = "someone@gmail.com"\n'


def _f(rule, sev, fp):
    return Finding(rule, "t", "pii", sev, "high", "a.py", 1, "s", "w", "x", fingerprint=fp)


# --------------------------------------------------------------------- verdict
def test_verdict_names_outsiders_and_plain_http():
    assert verdict(scan(SAMPLE)) == "Your code is talking to 4 outsiders, one over plain HTTP."


def test_verdict_clean_scan(tmp_path):
    (tmp_path / "ok.py").write_text("print('hi')\n")
    assert verdict(scan(tmp_path)) == "No privacy findings. Your code is keeping quiet."


def test_verdict_in_terminal_and_html():
    res = scan(SAMPLE)
    assert "Your code is talking to 4 outsiders" in render_terminal(res)
    assert "Your code is talking to 4 outsiders" in render_html(res)


# ------------------------------------------------------------------ fix-first
def test_top_actions_exact_recovery():
    findings = [_f("PII-CARD", "critical", "a"), _f("PII-EMAIL", "low", "b")]
    acts = top_actions(findings, compute_score(findings))
    assert acts[0]["rule_id"] == "PII-CARD" and acts[0]["recovered"] == 15
    assert acts[1]["recovered"] == 1


def test_top_actions_respects_per_rule_cap():
    findings = [_f("PII-IP", "critical", str(i)) for i in range(5)]
    score = compute_score(findings)
    assert score == 55  # only 3 of the 5 identical-rule findings deduct
    assert top_actions(findings, score)[0]["recovered"] == 45


def test_path_to_next_grade():
    res = scan(SAMPLE)
    assert path_to_next_grade(res.findings, res.score) == "Fix PII-CARD and COL-FORM-FIELD to move from F to D."
    assert path_to_next_grade([], 100) == "Already at the top grade (A)."
    assert path_to_next_grade([], None) is None


def test_fix_first_block_in_terminal():
    text = render_terminal(scan(SAMPLE))
    assert "FIX THESE FIRST" in text and "recover +15 points" in text
    assert "move from F to D" in text


# -------------------------------------------------------------------- summary
def test_summary_flag_terminal(capsys):
    assert main(["scan", str(SAMPLE), "--summary", "--no-color", "--no-history"]) == 0
    out = capsys.readouterr().out
    assert "FIX THESE FIRST" in out and "Your code is talking to 4 outsiders" in out
    assert "DATA INVENTORY" not in out and "FINDINGS" not in out


def test_summary_render_dispatch():
    out = render(scan(SAMPLE), "terminal", summary=True)
    assert "STOOLIE summary" in out and "FIX THESE FIRST" in out


# ------------------------------------------------------------------ local time
def test_format_local_time():
    s = format_local_time("2026-11-30T14:16:03+00:00")
    assert s.startswith("30 Nov 2026") and s.endswith(" local") and "+00:00" not in s
    assert format_local_time("not-a-date") == "not-a-date"
    assert "30 Nov 2026" in render_terminal(scan(SAMPLE)) or "local" in render_terminal(scan(SAMPLE))


# ------------------------------------------------------------------ compact Why/Fix + OSC 8
def test_compact_why_fix_only_for_critical_and_high(tmp_path):
    (tmp_path / "a.py").write_text(EMAIL)  # medium finding only
    res = scan(tmp_path)
    assert "Why:" not in render_terminal(res)
    assert "Why:" in render_terminal(res, verbose=True)
    (tmp_path / "b.py").write_text(CARD)  # critical finding
    assert "Why:" in render_terminal(scan(tmp_path))


def test_osc8_links_only_with_colour(tmp_path):
    (tmp_path / "a.py").write_text(EMAIL)
    res = scan(tmp_path)
    assert "\x1b]8;;file://" in render_terminal(res, color=True, target_arg=str(tmp_path))
    assert "\x1b]8" not in render_terminal(res, color=False, target_arg=str(tmp_path))
    assert "\x1b]8" not in render_terminal(res, color=True, ascii_only=True, target_arg=str(tmp_path))


# ------------------------------------------------------------------------ JSON
def test_json_fingerprint_and_is_new_absent_without_baseline():
    doc = json.loads(render_json(scan(SAMPLE)))
    assert doc["findings"][0]["fingerprint"]
    assert "is_new" not in doc["findings"][0]
    assert doc["metadata"]["baseline_active"] is False


# --------------------------------------------------------------------- baseline
def test_baseline_flow(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    work = tmp_path / "work"
    work.mkdir()
    (work / "a.py").write_text(EMAIL)
    base = tmp_path / "base.json"
    assert main(["scan", str(work), "--save-baseline", str(base), "--no-color"]) == 0
    capsys.readouterr()
    saved = json.loads(base.read_text(encoding="utf-8"))
    assert len(saved["fingerprints"]) == 1

    # unchanged scan against the baseline: nothing is new
    assert main(["scan", str(work), "--baseline", str(base), "--format", "json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["metadata"]["baseline_active"] is True
    assert all(f["is_new"] is False for f in doc["findings"])

    # a new critical finding is marked NEW and drives --fail-on
    (work / "b.py").write_text(CARD)
    assert main(["scan", str(work), "--baseline", str(base), "--fail-on", "critical", "--no-color"]) == 1
    out = capsys.readouterr().out
    assert "1 NEW" in out and "PII-CARD" in out

    # --new-only hides the known email finding from the report
    assert main(["scan", str(work), "--baseline", str(base), "--new-only", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "PII-CARD" in out and "PII-EMAIL" not in out
    assert "--new-only" in out


def test_baseline_missing_file_exit_2(tmp_path, capsys):
    (tmp_path / "a.py").write_text("x = 1\n")
    assert main(["scan", str(tmp_path), "--baseline", str(tmp_path / "nope.json")]) == 2
    assert "cannot read baseline" in capsys.readouterr().err


def test_new_only_without_baseline_warns(tmp_path, capsys):
    (tmp_path / "a.py").write_text(EMAIL)
    assert main(["scan", str(tmp_path), "--new-only", "--no-color", "--no-history"]) == 0
    assert "--new-only needs --baseline" in capsys.readouterr().err


# ------------------------------------------------------------------------- diff
def test_diff_command(tmp_path, capsys):
    (tmp_path / "a.py").write_text(EMAIL)
    old, new = tmp_path / "old.json", tmp_path / "new.json"
    assert main(["scan", str(tmp_path), "--format", "json", "--output", str(old), "--no-history"]) == 0
    (tmp_path / "b.py").write_text(CARD)
    assert main(["scan", str(tmp_path), "--format", "json", "--output", str(new), "--no-history"]) == 0
    capsys.readouterr()
    assert main(["diff", str(old), str(new)]) == 0
    out = capsys.readouterr().out
    assert "New findings: 1" in out and "PII-CARD" in out and "-15" in out
    assert main(["diff", str(old), str(tmp_path / "missing.json")]) == 2


def test_diff_reports_resolved():
    old = {"score": 90, "grade": "A", "findings": [{"rule_id": "PII-IP", "fingerprint": "x", "file": "a", "line": 1}]}
    new = {"score": 100, "grade": "A", "findings": []}
    d = diff_reports(old, new)
    assert len(d["resolved"]) == 1 and not d["added"] and d["rule_changes"] == {"PII-IP": (1, 0)}


# ------------------------------------------------------------------------ badge
def test_badge_svg_contents():
    svg = badge_svg("F", 24)
    assert svg.startswith("<svg") and "F · 24/100" in svg and "privacy grade" in svg


def test_badge_command_and_scan_flag(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.py").write_text("print('hi')\n")
    assert main(["badge", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "![Privacy Grade](stoolie-badge.svg)" in out
    assert (tmp_path / "stoolie-badge.svg").exists()
    assert main(["scan", str(tmp_path), "--badge-out", "b2.svg", "--no-history", "--no-color"]) == 0
    assert (tmp_path / "b2.svg").exists()


# --------------------------------------------------------------------- markdown
def test_markdown_format(capsys):
    assert main(["scan", str(SAMPLE), "--format", "markdown", "--no-history"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("## Stoolie Privacy Report")
    assert "Fix these first" in out and "- [ ]" in out  # policy checklist
    assert "not legal advice" in out


def test_markdown_summary(capsys):
    assert main(["scan", str(SAMPLE), "--format", "markdown", "--summary", "--no-history"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("## Stoolie summary")
    assert "Privacy-policy checklist" not in out


# ------------------------------------------------------------------------ SARIF
def test_sarif_structure(capsys):
    assert main(["scan", str(SAMPLE), "--format", "sarif", "--no-history"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-schema-2.1.0.json")
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "Stoolie"
    assert run["tool"]["driver"]["rules"]
    first = run["results"][0]
    assert first["ruleId"] and first["level"] in ("error", "warning", "note")
    loc = first["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] and loc["region"]["startLine"] >= 1
    assert first["partialFingerprints"]["stoolieFingerprint"]


# ---------------------------------------------------------------------- explain
def test_explain_known_rule(capsys):
    assert main(["explain", "PII-CARD"]) == 0
    out = capsys.readouterr().out
    for needle in ("Risk:", "Bad example:", "Good example:", "Fix:", "PCI DSS"):
        assert needle in out


def test_explain_tracker_rule(capsys):
    assert main(["explain", "TRK-HOTJAR"]) == 0
    assert "Hotjar" in capsys.readouterr().out


def test_explain_unknown_rule(capsys):
    assert main(["explain", "NOPE-1"]) == 2
    assert "unknown rule id" in capsys.readouterr().err


def test_explain_lists_every_rule(capsys):
    assert main(["explain"]) == 0
    out = capsys.readouterr().out
    assert "PII-CARD" in out and "TRK-HOTJAR" in out and "LOG-PII" in out


# ---------------------------------------------------------------------- history
def test_history_delta_and_no_history(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    work = tmp_path / "work"
    work.mkdir()
    (work / "a.py").write_text("print('hi')\n")
    assert main(["scan", str(work), "--no-color"]) == 0
    capsys.readouterr()
    assert (home / ".stoolie" / "history.json").exists()
    (work / "b.py").write_text(CARD)
    assert main(["scan", str(work), "--no-color"]) == 0
    assert "-15 since your last scan" in capsys.readouterr().out

    home2 = tmp_path / "home2"
    home2.mkdir()
    monkeypatch.setenv("HOME", str(home2))
    monkeypatch.setenv("USERPROFILE", str(home2))
    assert main(["scan", str(work), "--no-color", "--no-history"]) == 0
    assert not (home2 / ".stoolie" / "history.json").exists()


# ------------------------------------------------------------------ interactive
def test_suppress_line_python(tmp_path):
    f = tmp_path / "a.py"
    f.write_text('email = "x@gmail.com"\nother = 1\n')
    assert suppress_line(tmp_path, "a.py", 1, "PII-EMAIL") is True
    assert f.read_text().splitlines()[0].endswith("# stoolie: ignore[PII-EMAIL]")
    assert suppress_line(tmp_path, "a.py", 1, "PII-EMAIL") is False  # already suppressed
    assert suppress_line(tmp_path, "a.py", 99, "PII-EMAIL") is False  # no such line
    assert suppress_line(tmp_path, "missing.py", 1, "PII-EMAIL") is False


def test_suppress_line_comment_syntaxes(tmp_path):
    (tmp_path / "a.js").write_text("var x = 1;\n")
    assert suppress_line(tmp_path, "a.js", 1, "LOG-PII") is True
    assert "// stoolie: ignore[LOG-PII]" in (tmp_path / "a.js").read_text()
    assert comment_syntax_for("x.html") == ("<!-- ", " -->")
    assert comment_syntax_for("x.sql") == ("-- ", "")
    assert comment_syntax_for("x.unknown") == ("# ", "")


def test_ignore_file_appends_once(tmp_path):
    assert ignore_file(tmp_path, "a.py") is True
    assert ignore_file(tmp_path, "a.py") is False
    assert (tmp_path / ".stoolieignore").read_text().splitlines() == ["a.py"]


def test_run_interactive_scripted(tmp_path):
    (tmp_path / "a.py").write_text('email = "x@gmail.com"\n')
    res = scan(tmp_path)
    answers = iter(["s"])
    taken = run_interactive(res, tmp_path, ask=lambda prompt="": next(answers), tell=lambda *a: None)
    assert taken == 1
    assert "stoolie: ignore[PII-EMAIL]" in (tmp_path / "a.py").read_text()
    # and the rescan honours the suppression
    assert scan(tmp_path).findings == []


# ------------------------------------------------------------------ HTML extras
def test_html_v11_features():
    page = render_html(scan(SAMPLE))
    assert "Data Flow" in page and page.count("<svg") >= 2  # grade ring + data-flow diagram
    assert "Privacy-Policy Checklist" in page and "not legal advice" in page
    assert 'id="fsearch"' in page and 'id="ffile"' in page and 'id="fcat"' in page
    assert 'data-severity="critical"' in page and 'class="fgroup"' in page
    assert "copybtn" in page and "data-fix=" in page
    assert page.count("<script") == 1 and "<script src" not in page
    assert "@media print" in page and "details.fgroup{display:block!important}" in page


# --------------------------------------------------------------------- progress
def test_progress_detail_reports_totals(tmp_path):
    (tmp_path / "a.py").write_text(EMAIL)
    (tmp_path / "b.py").write_text("y = 2\n")
    seen = []
    scan(tmp_path, progress_detail=lambda d, t, n, f: seen.append((d, t, n, f)))
    assert seen[-1] == (2, 2, "b.py", 1)


# ------------------------------------------------------------------- A-grade line
def test_a_grade_line(tmp_path):
    (tmp_path / "ok.py").write_text("print('hi')\n")
    text = render_terminal(scan(tmp_path))
    assert "Grade A. Nothing here needs urgent attention." in text


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))


# --------------------------------------------------------------------- boot screen


def test_boot_text_has_banner_modules_and_full_bars():
    from stoolie.terminal import BOOT_MODULES, boot_text

    text = boot_text(now_iso="2026-11-30T15:00:00+00:00")
    assert "SYSTEM MODULES" in text and "INITIALIZING STOOLIE" in text
    for m in BOOT_MODULES:
        assert m in text
    assert text.count("100%") == len(BOOT_MODULES)
    assert "All modules initialized successfully." in text
    assert "30 Nov 2026" in text  # readable local time, not raw ISO


def test_play_boot_animated_writes_every_module():
    import io as _io

    from stoolie.terminal import BOOT_MODULES, play_boot

    buf = _io.StringIO()
    play_boot(buf, sleep=lambda _s: None)
    out = buf.getvalue()
    for m in BOOT_MODULES:
        assert m in out
    assert "All modules initialized successfully." in out


def test_no_boot_when_output_is_piped(capsys):
    from stoolie.cli import main

    assert main(["scan", "samples/leaky_app"]) == 0
    assert "SYSTEM MODULES" not in capsys.readouterr().out


def test_findings_table_lists_groups_with_costs(tmp_path):
    from stoolie.scanner import scan
    from stoolie.terminal import render_terminal

    (tmp_path / "a.py").write_text('card = "4242 4242 4242 4242"\n', encoding="utf-8")
    text = render_terminal(scan(tmp_path))
    assert "FIRST SEEN" in text
    assert "PII-CARD" in text and "-15" in text
    # the table sits above the detailed groups
    assert text.index("FIRST SEEN") < text.index("[ CRITICAL")
