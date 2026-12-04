# Contributing

Thanks for your interest in improving this project!

## Ground rules

1. **Scope**: This project is a defensive / authorized-use security tool.
   Contributions that add offensive capability against third-party,
   non-consenting systems (e.g. automated exploitation, credential
   spraying against arbitrary targets, payload delivery) will not be
   accepted. See `SECURITY.md` for the authorized-use policy.
2. **Tests**: Please add or update tests for any behavior change. Run
   `pytest -v` (or the project's test command) before opening a PR.
3. **Style**: Keep functions small and documented. Prefer the standard
   library over new dependencies unless there's a strong reason.
4. **Commits**: Write clear, descriptive commit messages.

## Development setup

```bash
git clone <this-repo-url>
cd <project-directory>
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Submitting changes

1. Fork the repository and create a feature branch.
2. Make your changes with tests.
3. Ensure the test suite passes.
4. Open a pull request describing what changed and why.

## Reporting bugs

Open an issue using the bug report template. For security
vulnerabilities in this project's own code, see `SECURITY.md` instead of
opening a public issue.
