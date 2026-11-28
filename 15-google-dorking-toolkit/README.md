# 15 · Google Dorking Toolkit

A curated library of "Google dorking" (advanced search-operator) queries for
passive attack-surface self-review, plus a small CLI helper that fills in
your domain and optionally opens each query in your browser.

## What this project is about

"Google dorking" refers to using a search engine's own advanced operators
(`site:`, `intitle:`, `ext:`, `cache:`, etc.) to surface publicly indexed
content that's easy to miss by browsing normally — exposed directory
listings, accidentally-indexed configuration files, verbose error pages,
forgotten subdomains, and more. Because it only queries what a search engine
has **already crawled and publicly indexed**, it never directly contacts or
probes the target's own servers — it's a passive OSINT technique, often the
very first thing a security assessment (or a site owner's own self-audit)
does.

## How it works

- `data/dorks.json` holds a curated set of dork templates, each with a
  category, a `{domain}`-templated query string, and an explanation of what
  it's useful for.
- `src/dork_helper.py` loads that file, substitutes your `--domain`, prints
  each ready-to-run query with its explanation, and (with `--open`) opens
  each one as a Google search in your default browser.

## Setup

```bash
python3 --version   # 3.9+, standard library only, no pip install needed
```

## Usage

```bash
# Print all dorks for your domain
python3 src/dork_helper.py --domain example.com

# Only one category
python3 src/dork_helper.py --domain example.com --category "Exposed documents"

# Open each query directly in your browser
python3 src/dork_helper.py --domain example.com --open
```

Example output:
```
Google dorking queries for: example.com

[Exposed directory listings]
  Query: intitle:"index of /" site:example.com
  Why:   Finds open directory listings, which can accidentally expose files...
```

## Project structure

```
15-google-dorking-toolkit/
├── src/dork_helper.py
├── data/dorks.json
├── README.md
├── SECURITY.md
├── LICENSE
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
└── .gitignore
```

## Learning extensions

- Add more dork categories (exposed `.git` folders, exposed cloud storage
  buckets, exposed webcam/IoT admin panels)
- Add a `--export` flag to save results as a Markdown checklist for a
  security report
- Cross-reference with the [Google Hacking Database (GHDB)](https://www.exploit-db.com/google-hacking-database)
  for an extensive, community-maintained reference

## License
MIT — see `LICENSE`.
