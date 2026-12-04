# Security Policy

## Purpose and scope of this tool

**Shodan Asset Exposure Monitor** reads data that
[Shodan](https://www.shodan.io/) has already collected through its own
internet-wide scanning, for IPs/domains *you specify*. It performs no
scanning of its own. It is intended for:

- Owners/operators monitoring their own internet-facing infrastructure
  for unexpected exposure (an open port that shouldn't be, a newly
  flagged CVE, a changed service banner).
- Security teams running a recurring, low-friction external-attack-
  surface check as part of their own asset-management process.

## Authorized / appropriate use policy

By using this tool you agree to only specify targets that are:

1. Infrastructure you personally own or administer, **or**
2. Infrastructure for which you hold explicit authorization to monitor
   (e.g. as part of a documented security engagement for a client).

Although Shodan's indexed data is publicly queryable by anyone with an
API key — this tool does not bypass any access control, and looking up
a single IP's Shodan record is not "hacking" in any technical sense —
repeatedly and specifically monitoring a third party's infrastructure
without a legitimate relationship to them is a reconnaissance activity
that can reasonably be seen as hostile or as a precursor to an attack,
and may violate Shodan's own
[terms of service](https://www.shodan.io/legal/terms) if done at scale
or for improper purposes. Use this tool on your own assets, or with
clear authorization.

## Data handled by this tool

- **Shodan API key**: read from `--api-key` or the `SHODAN_API_KEY`
  environment variable; never logged or written to the state file.
  Treat it as a secret (it's tied to your account's query quota).
- **Local state file** (`shodan_monitor_state.json` by default):
  contains the last-known open ports, service banners, hostnames, and
  associated CVEs for each monitored target. This is a map of your own
  infrastructure's current external exposure — treat it with the same
  sensitivity as a network diagram. Don't commit it to a public
  repository.
- **Webhook URL** (if used): treat as a secret — anyone with it can post
  messages to your Slack/Discord/Teams channel.

## Built-in safeguards

- Requires an interactive, typed authorization confirmation before
  every run, unless `--yes-i-own-this` is passed for scheduled/cron use.
- Validates the API key and reports remaining query credits before
  doing any lookups, so misconfiguration fails fast and visibly.
- Writes the state file atomically (write-to-temp, then rename) so an
  interrupted run can't corrupt your historical baseline.
- Sends webhook alerts only when a change meets or exceeds
  `--webhook-min-severity` (default: `warning`), to avoid alert fatigue
  from routine/info-level changes.

## Reporting a security issue in this project's code

If you find a bug in this tool itself (e.g. the state file or a crafted
Shodan API response could lead to unexpected behavior, or the
authorization gate can be bypassed unintentionally), please report it
privately via GitHub's "Report a vulnerability" feature on this
repository rather than opening a public issue.

## Acting on findings

If this tool flags a genuinely concerning exposure (an unexpected open
port, a new associated CVE):

1. Verify it directly against the host — Shodan's data can occasionally
   be stale or based on banner fingerprinting that doesn't perfectly
   match the real service.
2. Remediate through your normal change-management process (close the
   port, patch the service, rotate credentials if applicable).
3. Re-run the monitor afterward to confirm the exposure is gone (it will
   show as a "closed_port" / info-level change).

## Upstream service

This tool depends on Shodan's own API and data. For questions about
Shodan's own data accuracy, scanning practices, or to request your own
IP be excluded from their scans, see
[Shodan's documentation](https://help.shodan.io/) and their
[opt-out page](https://www.shodan.io/optout).

## No warranty

This software is provided "as is", without warranty of any kind. See
[LICENSE](LICENSE).
