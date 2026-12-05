# Stoolie

![CI](https://github.com/faizi-cybsec/Stoolie/actions/workflows/ci.yml/badge.svg)
![License](https://img.shields.io/github/license/faizi-cybsec/Stoolie)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
[![RepoGrade](https://www.repo-grade.com/api/badge/faizi-cybsec/stoolie)](https://www.repo-grade.com/report/faizi-cybsec/stoolie)

> **Your code is informing on your users. Read its statement first.**

 ![Stoolie scanning a leaky app](docs/demo.gif)

Stoolie is a **privacy scanner for code repositories**. Security scanners such as Semgrep and Gitleaks
look for vulnerabilities and leaked secrets. Stoolie asks a different question: *what personal data does
this code touch, collect, store, log, and send to third parties?* Point it at a folder or a GitHub repo
and it prints a **Privacy Grade**, a data inventory, a list of third parties your code talks to, and
concrete fixes. It is pure Python standard library, works offline, and never runs the code it scans.

![Stoolie scanning the deliberately leaky sample app: Privacy Grade F, with a Luhn-valid card number, a CNIC, trackers and an unencrypted data flow found](docs/scan-report.png)

## What's new in 1.1.0

- **Guidance in every report**: a one-line verdict under the grade ("Your code is talking to 4 outsiders,
  one over plain HTTP."), a **Fix these first** list with the *exact* score each fix recovers, and the
  cheapest path to the next grade. `--summary` prints just that, on one screen.
- **Baselines**: `--save-baseline` remembers a scan's findings; later scans mark what is **NEW**,
  `--new-only` hides the known findings, and `--fail-on` can key off new findings only.
- **Score history**: repeat scans of the same target show the delta ("+12 since your last scan").
  Stored locally in `~/.stoolie/history.json`; `--no-history` opts out.
- **`stoolie diff old.json new.json`**: score delta, new and resolved findings, per-rule changes.
- **`stoolie explain PII-CARD`**: what a rule catches, a bad and a good example, and how to fix it.
- **More formats**: `--format markdown` (made for pull request comments) and `--format sarif`
  (SARIF 2.1.0, for GitHub's Security tab).
- **Richer HTML**: severity/file/category filters and search, a data-flow diagram, copy buttons for
  fixes, and a generated privacy-policy checklist. Still one self-contained file.
- **Grade badge**: `stoolie badge` (or `--badge-out`) writes a static SVG badge for your README.
- **`--interactive`**: step through findings and suppress a line or ignore a file, one at a time.
- **Terminal polish**: inventory bars, third parties riskiest first, readable local time, distinct
  severity patterns with or without colour, Why/Fix only for critical and high findings by default
  (`--verbose` for all), and clickable file:line links in supported terminals.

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

## Quick start

```bash
stoolie scan .                                        # scan a local folder
stoolie scan https://github.com/user/repo             # clone to a temp folder, scan, clean up
stoolie scan . --format html --output report.html     # shareable report (or --format json)
stoolie scan . --report                               # terminal scan + write stoolie-report.html in one run
stoolie scan . --open                                 # terminal scan + open the HTML report in your browser
stoolie scan . --summary                              # one screen: grade, verdict, top fixes, next grade
stoolie scan . --fail-on high                         # exit code 1 if anything is high or worse (CI)
stoolie scan . --verbose                              # list every finding, not just examples per rule
stoolie scan . --ascii                                # plain ASCII drawing for legacy consoles
stoolie scan . --interactive                          # step through findings, suppress or ignore each
stoolie explain PII-CARD                              # what a rule catches, with bad/good examples
stoolie badge                                         # scan the current folder, print a README badge snippet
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

- **Terminal** (default): a boot screen on interactive terminals (`--no-banner` skips it), then a
  header with a readable local time, Privacy Grade with a verdict line and a Fix-these-first list,
  Data Inventory with bars (Contact data, Financial data, Location, Device & identifiers,
  Behavioural/analytics), Third-Party Sharing riskiest first, then a findings summary table and
  the findings themselves as rail cards grouped by rule. Why/Fix text is shown for critical and
  high findings; `--verbose` shows everything.
- **HTML**: one self-contained dark-theme file with collapsible severity groups, filters and search
  (severity, file, category, text), a data-flow diagram, copy buttons for fixes, and a privacy-policy
  checklist generated from what was detected. No external assets.
- **Markdown** (`--format markdown`): the summary as markdown — grade, verdict, counts, top fixes,
  findings list and the policy checklist. Made for pull request comments.
- **SARIF** (`--format sarif`): SARIF 2.1.0 for GitHub code scanning; upload it with
  `github/codeql-action/upload-sarif` and findings appear in the repo's Security tab.
- **JSON**: top-level keys `metadata` (tool, version, target, scanned_at, files_scanned, files_ignored, findings_suppressed, duration_seconds),
  `score`, `grade`, `severity_counts`, `inventory`, `third_parties` (domain, service, company, count, files,
  insecure) and `findings` (rule_id, title, category, severity, confidence, file, line, snippet,
  explanation, recommendation, data_category, fingerprint — plus `is_new` when a baseline is active).
  Easy for other tools to ingest.

## Baselines, history and badges

```bash
stoolie scan . --save-baseline                        # remember this scan's findings (.stoolie-baseline.json)
stoolie scan . --baseline .stoolie-baseline.json      # mark findings that are NEW since the baseline
stoolie scan . --baseline .stoolie-baseline.json --new-only --fail-on high
                                                      # CI: fail only on NEW high findings
stoolie diff old-report.json new-report.json          # what changed between two scans
stoolie scan . --badge-out stoolie-badge.svg          # static README grade badge (or: stoolie badge)
```

Repeat scans of the same target also show a score delta from `~/.stoolie/history.json`
(e.g. "+12 since your last scan"). It is a local file only; pass `--no-history` to opt out.

## In CI

- **GitHub Action**: this repo is its own composite action —
  `uses: faizi-cybsec/Stoolie@v1` with inputs `path`, `fail-on`, `format`, `output`.
  The bundled workflow (`.github/workflows/privacy-scan.yml`) also posts the `--summary`
  markdown as a pull request comment.
- **pre-commit**: add the hook from `.pre-commit-hooks.yaml`
  (`repo: https://github.com/faizi-cybsec/Stoolie`, `rev: v1.1.0`, `id: stoolie`) and commits
  fail on high-severity findings.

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

This repository's own `.stoolieignore` excludes `tests/`, `samples/`, `stoolie/data/`,
`stoolie/detectors.py` and `stoolie/rules.py` (the explain examples are planted on purpose),
so its self-scan grade does not cover those paths.

## Project structure

```text
Stoolie/
├── stoolie/
│   ├── cli.py         # argparse, scan / explain / diff / badge commands, exit codes
│   ├── scanner.py     # file walking, skip rules, ignores
│   ├── detectors.py   # the five detector groups
│   ├── patterns.py    # regexes, Luhn, IBAN and IP checks
│   ├── rules.py       # the rule registry: metadata + examples for detectors and explain
│   ├── models.py      # shared data containers
│   ├── inventory.py   # data categories, third-party extraction
│   ├── scoring.py     # score and grade
│   ├── summary.py     # verdict, fix-first actions, path to next grade, policy checklist
│   ├── terminal.py    # terminal renderer + one-screen summary
│   ├── report.py      # HTML / JSON / Markdown reports
│   ├── sarif.py       # SARIF 2.1.0 output
│   ├── theme.py       # colours and symbols, one source for terminal and HTML
│   ├── progress.py    # self-erasing progress line (stderr only, pipes stay clean)
│   ├── history.py     # per-target score history (~/.stoolie/history.json)
│   ├── compare.py     # before/after diff of two JSON reports
│   ├── badge.py       # static README grade badge (SVG)
│   ├── interactive.py # --interactive suppress/ignore walkthrough
│   └── data/trackers.json
├── samples/leaky_app/ # the demo
├── tests/             # pytest, fully offline
├── install.bat        # one-step Windows install
├── action.yml         # reusable GitHub Action (composite)
├── .pre-commit-hooks.yaml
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
