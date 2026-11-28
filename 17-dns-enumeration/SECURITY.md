# Security Policy

## About This Project

This is an **educational** project (#17 in a beginner ethical-hacking
curriculum) demonstrating standard DNS enumeration techniques: record
lookups, zone-transfer (AXFR) testing, and wordlist-based subdomain
brute forcing. It is intended for use in authorized security testing,
CTFs, personal lab environments, and learning - not as a production
security product.

## Supported Versions

| Version | Supported          | Notes                          |
| ------- | ------------------ | ------------------------------- |
| 1.0.x   | :white_check_mark: | Current educational release     |

As an educational/teaching project, there is no long-term maintenance
guarantee or formal support lifecycle. The current version in the `main`
branch is considered the supported one.

## Reporting a Vulnerability

If you discover a security issue in this tool (for example, a way the
script could be tricked into unsafe behavior, an injection vector via a
malicious DNS response, or a dependency vulnerability), please report it
responsibly:

- **Preferred**: open a private **GitHub Security Advisory** on this
  repository (`Security` tab -> `Report a vulnerability`).
- **Alternative**: email **security@example.com** (placeholder address -
  replace with a real monitored address before any real-world
  deployment) with a description of the issue, steps to reproduce, and
  its potential impact.

Please do not open a public GitHub issue for security reports. We aim to
acknowledge reports within 5 business days. Since this is an educational
project, fixes are best-effort rather than SLA-bound.

## Scope

In scope for security reports:

- The `dns_enum.py` script and any code in this repository
- Dependency issues in `requirements.txt` (e.g. a known CVE in
  `dnspython`)
- Documentation that could lead a learner to use the tool unsafely or
  illegally

Out of scope:

- Vulnerabilities in third-party DNS servers or infrastructure you test
  this tool against (report those to the owner of that infrastructure)
- General DNS protocol weaknesses (these are documented, well-known
  protocol properties, not bugs in this project)

## Tool-Specific Responsible-Use Notes

This tool performs active network reconnaissance. Please follow these
guidelines to use it safely and responsibly:

### 1. Authorization is required

Only run this tool against domains/infrastructure you own, or for which
you have explicit, documented authorization (e.g. a signed penetration
test scope or rules-of-engagement agreement, or a domain/lab you control).
Unauthorized zone transfer attempts and subdomain brute forcing can be
indistinguishable, from the target's perspective, from a real attack.

### 2. Rate limiting / thread count

The `--threads` option controls how many concurrent DNS lookups the
subdomain brute-force step performs. The default (20) is a reasonable
balance between speed and politeness for small-to-medium wordlists.

- Avoid very large thread counts (hundreds+) against a single target,
  especially combined with large wordlists - this can resemble a
  denial-of-service attempt against the target's DNS infrastructure,
  even if unintentional.
- If you are testing a production system, prefer lower thread counts and
  coordinate timing with the system owner/defenders where possible.
- Consider the `--timeout` setting as well: very short timeouts can cause
  excessive retries at the OS/resolver level under some configurations.

### 3. DNS amplification awareness

This tool only sends standard, small DNS queries and does not forge
source addresses, so it does not itself perform a DNS amplification
attack. However, learners should be aware that:

- DNS amplification attacks abuse DNS servers that respond to
  **spoofed-source** queries (typically large `ANY`/`TXT` queries) to
  flood a victim with disproportionately large responses.
- This tool never spoofs source addresses and never sends queries
  designed to be unusually large, but understanding amplification is
  part of understanding why DNS infrastructure operators rate-limit and
  monitor the very techniques this tool demonstrates (zone transfers,
  bulk queries). Misusing any DNS tool at scale can contribute to
  infrastructure strain even without being a "true" amplification
  attack.

### 4. Zone transfers are a disclosure, not an exploit

If this tool reports a successful zone transfer, treat that as a
**finding to responsibly disclose** to the domain owner (if it isn't you),
not as data to use, publish, or act on further. A successful AXFR hands
over the complete DNS zone, which may include internal hostnames and
infrastructure details the owner did not intend to expose.

### 5. Logging and detection

Assume that any DNS queries this tool makes - including the "failed"
zone transfer attempts and every subdomain brute-force guess - can and
likely will be logged by the target's DNS servers, upstream resolvers,
or security monitoring. Running this tool is not a "stealthy" or
"invisible" action.
