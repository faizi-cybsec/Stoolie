# Contributing to Stoolie

First of all, thank you for considering contributing to Stoolie!

Stoolie is an offline-first repository privacy scanner designed to help developers identify potential privacy risks in their code. Contributions of all kinds are welcome, including bug reports, detector improvements, documentation updates, tests, and feature suggestions.

## Getting Started

### 1. Fork the repository

Fork [Stoolie](https://github.com/faizi-cybsec/Stoolie) and clone your fork:

```bash
git clone https://github.com/YOUR_USERNAME/Stoolie.git
cd Stoolie
```

### 2. Set up the development environment

Stoolie requires Python 3.10 or later.

Create and activate a virtual environment:

```bash
python -m venv .venv
```

Activate it:

**Linux/macOS:**
```bash
source .venv/bin/activate
```

**Windows:**
```powershell
.venv\Scripts\activate
```

Install Stoolie in development mode with its development dependencies:

```bash
pip install -e ".[dev]"
```

## Making Changes

1. Create a separate branch for your contribution:

   ```bash
   git checkout -b feature/your-feature-name
   ```

2. Make your changes while keeping the existing project architecture and coding conventions consistent.

3. Add or update tests whenever you introduce new functionality or fix a bug.

4. Avoid introducing unnecessary runtime dependencies. Stoolie's core scanner is designed to work offline without third-party runtime packages.

## Code Style

Please follow these guidelines:

- Write clear, readable Python code.
- Follow PEP 8 conventions.
- Use meaningful variable and function names.
- Add comments where they genuinely improve understanding.
- Keep detector logic modular and maintainable.
- Handle errors gracefully.
- Avoid exposing sensitive values in terminal output or generated reports.
- Preserve existing CLI behavior unless a change is intentional and documented.

## Running Tests

Run the test suite before submitting your changes:

```bash
pytest
```

Run the same lint, format and type checks as CI:

```bash
ruff check .
ruff format --check .
mypy stoolie/
```

If the format check fails, run `ruff format .` and commit the result.

You can also test the sample application:

```bash
stoolie scan samples/leaky_app
```

Check that your changes do not break existing functionality.

## Submitting a Pull Request

1. Commit your changes with a clear and descriptive message:

   ```bash
   git add .
   git commit -m "Add: description of your changes"
   ```

2. Push your branch:

   ```bash
   git push origin feature/your-feature-name
   ```

3. Open a Pull Request against the `main` branch of the original repository.

4. Describe:
   - What you changed.
   - Why the change is needed.
   - How you tested it.
   - Any relevant issues or limitations.

5. Be responsive to review feedback and make any requested improvements.

## Reporting Bugs and Suggesting Features

Please use [GitHub Issues](https://github.com/faizi-cybsec/Stoolie/issues) to report bugs or suggest improvements.

When reporting a bug, include:

- A clear description of the problem.
- Steps to reproduce it.
- Expected and actual behavior.
- Relevant error messages or output.
- Your Python version and operating system.

**Security or privacy vulnerabilities:** Please avoid publicly sharing sensitive exploit details or real personal data in an issue. Use an appropriate private disclosure channel where possible.

## Good First Contributions

New contributors can help by:

- Improving documentation.
- Adding tests for existing detectors.
- Improving detection accuracy.
- Reducing false positives.
- Adding support for additional privacy-related patterns.
- Improving report readability and accessibility.

Thank you for helping make Stoolie better!
