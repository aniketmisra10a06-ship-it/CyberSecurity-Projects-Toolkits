# Contributing

Thanks for your interest in improving this project. It is an educational, lab-only
security/networking learning resource, so contributions should keep that spirit.

## Ground rules

1. **Defensive and educational intent only.** Do not submit changes that turn a
   demo/lab tool into something optimized for unauthorized use against third
   parties (e.g., removing safety checks, scope confirmations, or rate limits
   meant to keep the tool lab-bound).
2. **No real-world targets in examples.** Sample commands, configs, and docs
   must use `127.0.0.1`, `localhost`, RFC 1918 private ranges (`192.168.x.x`,
   `10.x.x.x`), or clearly fictitious names.
3. **Keep dependencies minimal** and prefer the Python standard library where
   reasonable, so the project stays easy to audit.

## How to contribute

1. Fork the repo and create a feature branch.
2. Make your change with clear commit messages.
3. If you touch behavior, update `README.md` and, if relevant, `SECURITY.md`.
4. Open a pull request describing *what* changed and *why*.

## Reporting bugs

Open an issue with:
- What you ran (command/flags)
- What you expected
- What happened instead (logs/output, with secrets redacted)

## Reporting security issues

Do **not** open a public issue for a security vulnerability in this tool itself.
See `SECURITY.md` for the private reporting process.
