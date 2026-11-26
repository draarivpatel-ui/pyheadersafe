# Contributing

Thanks for helping improve pyheadersafe. The project has zero runtime dependencies and targets Python 3.9 through 3.13.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Running tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

Every change must keep the suite green on Python 3.9 syntax. No third-party test packages are used.

## Guidelines

- Keep the runtime dependency list empty.
- Add a test for every new validation rule or bug fix.
- Use typing annotations on all public functions.
- Never emit a header name or value without validation.
- Prefer explicit opt-in for unsafe behavior.
- Do not add em dashes or en dashes to source, docs or tests.

## Pull requests

1. Fork the repository and create a focused branch.
2. Describe the security impact of the change.
3. Run the full suite and paste the result.
4. Keep commits small and self-contained.

## Good first issues

See [docs/good-first-issues.md](docs/good-first-issues.md) for fifteen modular starter tasks.
