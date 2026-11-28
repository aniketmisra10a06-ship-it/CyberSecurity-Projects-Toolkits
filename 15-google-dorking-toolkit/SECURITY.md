# Security Policy

## Purpose and intended use

This tool only constructs and (optionally) opens search-engine queries using
publicly documented advanced search operators. It never directly contacts,
scans, or probes the domain you specify — all information it can possibly
surface was already crawled and indexed by the search engine itself.

## ⚠️ Legal and ethical notice

- Only use this against a domain you **own** or have **explicit
  authorization** to assess. Even though dorking itself only queries a
  public search index, acting on what you find (e.g., accessing an exposed
  file or system you discover) without authorization is a separate action
  that can be illegal — this tool stops at generating/opening search
  queries, and you are responsible for what you do with the results.
- If you discover sensitive exposed data belonging to **your own**
  organization, follow responsible internal remediation (take the content
  down, rotate any exposed secrets, request search-engine re-indexing/removal).
- If you discover sensitive exposed data belonging to **someone else's**
  organization while researching your own assets (e.g., a shared hosting
  misconfiguration), consider responsible disclosure to that organization
  rather than further access or use of the data.

## Supported versions

Educational single-version project; always use the latest copy.

## Reporting a vulnerability in this tool

This is a simple, local CLI tool with no network code of its own beyond
opening URLs in your default browser via the standard library's `webbrowser`
module.

- Open a **private security advisory** on the repository, or
- Email the maintainer listed in the repository profile with subject
  `SECURITY: google-dorking-toolkit`.

Of particular interest: any way a crafted `--domain` value could result in
an unexpected URL being opened (e.g., bypassing the intended Google search
URL structure).

## Known limitations

- Query templates in `data/dorks.json` are illustrative and not exhaustive —
  consult the community-maintained Google Hacking Database (GHDB) for a much
  larger reference set.
- Search engines change ranking/indexing and operator support over time;
  some operators here may behave differently or be deprecated in the future.
- `--open` will open one browser tab per matching dork, which can be a lot of
  tabs for the full, uncategorized list — use `--category` to narrow it down.
