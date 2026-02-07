# Contributing

AIShield is security infrastructure. Contributions are welcome, but changes must be defensible, testable, and easy to audit.

## Development setup

Prerequisites:

- Python 3.10+

Create a virtual environment and install editable packages:

```bash
python -m venv .venv
source .venv/bin/activate

pip install -e ./sdk
pip install -e ./backend
```

Environment:

```bash
cp .env.example .env
# Set DATABASE_URL
```

Run backend:

```bash
uvicorn app.main:app --reload --app-dir backend
```

## Coding expectations

- Keep detectors explainable. Evidence should support triage.
- Prefer small, reviewable PRs.
- Avoid introducing dependencies unless justified.
- No secrets in git. Never commit `.env`, credentials, or key material.

## Testing expectations

- If you change scoring or detection logic, add or update adversarial scenarios.
- Ensure the project imports cleanly (`python -m py_compile ...` is acceptable for smoke checks).
- Run unit tests where available.

## Pull request etiquette

A good PR includes:

- What changed and why
- How to reproduce / test
- Any known tradeoffs
- Security implications (false positives/negatives, bypass risk)

## Pre-commit / secret scanning

If you have `gitleaks` installed, run:

```bash
gitleaks detect
```

We also recommend using a pre-commit hook as a safety net.
