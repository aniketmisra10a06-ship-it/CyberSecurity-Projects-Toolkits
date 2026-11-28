# Security Policy

This is an **educational** project (part of a beginner ethical-hacking / web
security curriculum, project #24: "HTTP Headers Analysis"). It is a local
command-line tool that inspects *your own* HTTP responses — it does not
collect, store, or transmit data to any third party, and it has no network
listener of its own.

## Supported Versions

| Version | Supported          | Notes                         |
| ------- | ------------------ | ------------------------------ |
| 1.0.x   | :white_check_mark: | Current educational release    |
| < 1.0   | :x:                 | Pre-release / not published    |

As an educational, single-script project there is no long-term support
guarantee or formal release train; "supported" means the current version in
this repository is maintained on a best-effort basis.

## Scope

In scope for this tool:
- Fetching and parsing HTTP response headers from a URL you provide.
- Scoring and reporting on the presence/quality of well-known security
  headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options,
  Referrer-Policy, Permissions-Policy, Set-Cookie flags, Server/X-Powered-By,
  CORS).

Out of scope (this tool does **not** do any of the following, and should
never be modified to do so under this project's intended use):
- Active exploitation, fuzzing, brute forcing, or vulnerability scanning
  beyond reading response headers.
- Bypassing authentication, rate limits, WAFs, or CAPTCHAs.
- Any form of denial-of-service testing.

## Reporting a Vulnerability

This is a training/portfolio project, not a maintained production service.
If you find a security issue in the *tool itself* (for example, a bug that
could make it behave unsafely, such as an injection vulnerability in how it
parses responses, or unsafe handling of `--insecure`/TLS verification):

- Placeholder contact: open an issue in this repository's issue tracker, or
  email **security@example.invalid** (replace with a real address before any
  public/production use).
- Please include: the version/commit you tested, the command you ran, and
  the observed vs. expected behavior.
- As this is an educational project maintained on a best-effort basis, there
  is no guaranteed response SLA, but reports will be reviewed.

Do not use this reporting channel to report vulnerabilities in *websites you
scanned with this tool* — report those to the website's own owner/security
team, not to this project.

## Responsible Use Notes

- **Rate limiting in bulk mode.** When analyzing a list of URLs with
  `--file`, the tool waits `--delay` seconds (default: 1.0s) between
  requests specifically to avoid accidentally hammering third-party servers,
  which could look like (or cause) a denial-of-service condition and could
  violate a site's Terms of Service. Do not set `--delay 0` against
  third-party infrastructure you do not control or have not been authorized
  to test at volume.
- **No stored credentials.** The tool does not accept or store
  authentication credentials; it only inspects the headers of a normal,
  unauthenticated GET/HEAD request.
- **TLS verification is on by default.** `--insecure` disables certificate
  verification and is intended only for local lab targets with self-signed
  certificates. Do not use it against production third-party sites.
- **This tool is passive.** It performs the same kind of request a web
  browser makes when you visit a page. It does not attempt to exploit any
  weakness it reports — it only reports what the server already disclosed in
  its own response headers.
- See the "Legal & Ethical Use" section of `README.md` for the full policy
  on using this tool against sites you do not own or operate.
