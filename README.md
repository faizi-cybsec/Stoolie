# Stoolie

![CI](https://github.com/faizi-cybsec/Stoolie/actions/workflows/ci.yml/badge.svg)
![License](https://img.shields.io/github/license/faizi-cybsec/Stoolie)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
[![RepoGrade](https://www.repo-grade.com/api/badge/faizi-cybsec/stoolie)](https://www.repo-grade.com/report/faizi-cybsec/stoolie)

> **Your code is informing on your users. Read its statement first.**

Stoolie is a **privacy scanner for code repositories**. Security scanners such as Semgrep and Gitleaks
look for vulnerabilities and leaked secrets. Stoolie asks a different question: *what personal data does
this code touch, collect, store, log, and send to third parties?* Point it at a folder or a GitHub repo
and it prints a **Privacy Grade**, a data inventory, a list of third parties your code talks to, and
concrete fixes. It is pure Python standard library, works offline, and never runs the code it scans.

![Stoolie scanning the deliberately leaky sample app: Privacy Grade F, with a Luhn-valid card number, a CNIC, trackers and an unencrypted data flow found](docs/scan-report.png)

## Privacy Grade

The score starts at **100** and drops for every finding: **critical -15, high -8, medium -4, low -1**
(minimum 0). Each rule counts at most **3 times**, so one repeated problem cannot zero the score.
Grades: **A** 90+, **B** 75+, **C** 60+, **D** 40+, **F** below 40. If no file was scanned, the grade is
**N/A** (`score` is `null` in JSON).

This is a simple heuristic to compare scans of the same project over time. It is **not** a
certification and not a legal assessment.

## Install

Requires Python 3.10+. No other dependencies.

```bash
git clone https://github.com/faizi-cybsec/Stoolie.git
cd Stoolie
pip install -e .
```

On Windows, `install.bat` in the repo root does the same install in one step — it uses the
Python launcher (`py`) and keeps the output to a single OK/FAILED line.

## Quick start

```bash
stoolie scan .                                        # scan a local folder
stoolie scan https://github.com/user/repo             # clone to a temp folder, scan, clean up
stoolie scan . --format html --output report.html     # shareable report (or --format json)
stoolie scan . --fail-on high                         # exit code 1 if anything is high or worse (CI)
stoolie scan . --verbose                             # list every finding, not just examples per rule
stoolie scan . --ascii                               # plain ASCII drawing for legacy consoles
```

Exit codes: `0` ok, `1` `--fail-on` triggered, `2` usage or input error, or `--fail-on` used when no file
was scanned. Scanning a GitHub URL needs `git` 2.26 or newer; cloning is the only network activity.

Optional environment variables (Stoolie does not read `.env` files): `STOOLIE_MAX_REPO_MB` sets the
default for `--max-repo-mb` (100; `0` disables the limit), `NO_COLOR` turns off terminal colours and `FORCE_COLOR=1` keeps them in CI logs (`--no-color` wins over both).

Files over 1 MB are not downloaded. `--max-repo-mb` limits the total size of the downloaded data and is
checked before files are written to disk; it does not cap the download itself.

## What it detects

1. **Personal data in code**: email addresses (personal domains rated higher), phone numbers (international and
   Pakistani `03XX-XXXXXXX`), card numbers (must pass the Luhn check *and* match a real card network, so random
   digits are ignored), Pakistani CNIC `#####-#######-#`, hardcoded IP addresses, GPS coordinates, IBANs
   (checksum verified), and dates of birth in sample data. Values Stoolie detects are **masked in every report snippet**; anything it does not recognise is shown as written. Documentation and
   text files are scanned too. Third-party domain names (which can be IP addresses) are shown as written.
2. **Trackers and analytics**: Google Analytics, Google Tag Manager, Meta Pixel, Mixpanel, Amplitude, Hotjar,
   Microsoft Clarity, FullStory, Sentry, Segment, PostHog, Intercom, Crisp, Firebase Analytics, TikTok Pixel,
   LinkedIn Insight Tag. Session-replay tools (Hotjar, Clarity, FullStory) are rated **high**.
   Signatures live in `stoolie/data/trackers.json`; add your own by copying an entry.
3. **Third-party data flows**: every external domain used by `fetch`, `axios`, `requests`, `urllib`,
   `<form action>`, `<script src>`, `<img src>` and API base URLs, mapped to a known service or
   "unknown service". Data sent over plain `http://` is a **high** finding.
4. **Collection points**: form fields asking for email, password, phone, date of birth, address, CNIC, SSN,
   location or name; geolocation, camera/microphone, contacts and clipboard APIs; user data written to
   `localStorage`, cookies and mobile preferences; sensitive Android manifest permissions (one finding each).
5. **Personal data in logs**: `print`, `console.log` and logging calls that include `user`, `email`,
   `password`, `token`, `phone`, `address`, `profile` and similar. This is a heuristic and is labelled low or
   medium confidence.

Every finding has a rule id, title, category, severity, confidence, file, line, a trimmed snippet (max 100
characters), an explanation, and a recommendation.

## Try the demo

`samples/leaky_app` is a tiny fake shop that is **deliberately privacy-hostile**:

```bash
stoolie scan samples/leaky_app
```

It plants a known set of problems, and Stoolie should find all of them:

| Planted problem | Rule |
| --- | --- |
| 1 Luhn-valid card number | `PII-CARD` |
| 2 hardcoded personal emails | `PII-EMAIL` (x2) |
| 1 CNIC | `PII-CNIC` |
| Google Analytics, Meta Pixel, Hotjar | `TRK-GOOGLE-ANALYTICS`, `TRK-META-PIXEL`, `TRK-HOTJAR` |
| 1 `http://` data POST | `FLOW-HTTP` |
| Form with email, date of birth, address | `COL-FORM-FIELD` |
| Geolocation call | `COL-GEO` |
| `console.log(user)` | `LOG-PII` |
| Email saved in `localStorage` | `COL-STORAGE` |

Expect a low grade, all 5 inventory categories filled, and `collect.shadyads.io` marked **plain http**.

## Reports

- **Terminal** (default): boxed header, Privacy Grade panel with a severity bar, Data Inventory (Contact data, Financial data, Location,
  Device & identifiers, Behavioural/analytics), Third-Party Sharing, then findings grouped by rule within each
  severity — repeats collapse to a count with examples, and `--verbose` lists every finding. A clean scan gets
  its own ✓ panel instead of empty sections. Colours switch off automatically when output is piped to a file.
- **HTML**: one self-contained dark-theme file with collapsible severity groups. No external assets.
  A clean scan shows a ✓ "No privacy findings" card, and scan notes are styled as warnings only when the
  scan itself was incomplete.
- **JSON**: top-level keys `metadata` (tool, version, target, scanned_at, files_scanned, files_ignored, findings_suppressed, duration_seconds),
  `score`, `grade`, `severity_counts`, `inventory`, `third_parties` (domain, service, company, count, files,
  insecure) and `findings` (rule_id, title, category, severity, confidence, file, line, snippet,
  explanation, recommendation, data_category). Easy for other tools to ingest.

## Suppressing findings

Skip paths with a `.stoolieignore` file in the scanned folder (globs, one per line, `#` comments):

```text
# skip test fixtures and logs
tests/
*.log
docs/old/*
```

Silence one line with a comment, for every rule or only the ones you list:

```python
TEST_CARD = "4242 4242 4242 4242"  # stoolie: ignore
TEST_CARD = "4242 4242 4242 4242"  # stoolie: ignore[PII-CARD]
```

The marker must be in a comment; text inside a string does not count. Reports show how many paths and
findings were hidden.

Local scans honour `.stoolieignore` and comments. **GitHub URL scans disregard them by default**, so a
repository cannot hide its own findings. Override with `--use-ignore` or `--no-ignore`.

Always skipped: version control, dependency, cache and editor folders (such as `.git`, `node_modules`,
`venv`, `__pycache__`, `.vscode`), `build` and `dist` (reported in the scan notes), binary files, files over
1 MB, minified files and common lockfiles. UTF-16 files with a byte order mark are scanned. Only the first
4000 characters of a line are scanned, and the scan is marked incomplete when a line is longer.

This repository's own `.stoolieignore` excludes `tests/`, `samples/`, `stoolie/data/` and
`stoolie/detectors.py`, so its self-scan grade does not cover those paths.

## Project structure

```text
Stoolie/
├── stoolie/
│   ├── cli.py         # argparse, scan command, exit codes
│   ├── scanner.py     # file walking, skip rules, ignores
│   ├── detectors.py   # the five detector groups
│   ├── patterns.py    # regexes, Luhn, IBAN and IP checks
│   ├── models.py      # shared data containers
│   ├── inventory.py   # data categories, third-party extraction
│   ├── scoring.py     # score and grade
│   ├── report.py      # terminal / HTML / JSON reports
│   ├── terminal.py    # terminal layout: header, grade panel, grouped findings
│   ├── summary.py     # presentation helpers shared by the reports
│   ├── theme.py       # colours and symbols, one source for terminal and HTML
│   ├── progress.py    # self-erasing progress line (stderr only, pipes stay clean)
│   └── data/trackers.json
├── samples/leaky_app/ # the demo
├── tests/             # pytest, fully offline
├── install.bat        # one-step Windows install
└── .github/           # workflows, templates and community files
```

## Testing

```bash
pip install -e ".[dev]" && pytest      # fully offline
```

## Responsible use

Only scan code you own or are allowed to review. Findings are **heuristics, not legal advice**: expect some
false positives and some misses, and talk to a qualified person about GDPR or similar obligations.

## License and author

MIT. See [LICENSE](LICENSE). Made by **Faizan Ahmed**, BS Cyber Security student, Superior University.
[GitHub](https://github.com/faizi-cybsec) · [LinkedIn](https://www.linkedin.com/in/faizi-cybsec/)
