# Backport audit

Initial audit date: 2026-12-04. Qualification update: 2026-12-05.

## Current decision: bionic3

Technical acceptance passed for the qualified amd64 artifacts and the
specific Ubuntu 18.04.6 deployment. See [ACCEPTANCE.md](ACCEPTANCE.md)
for evidence, scope and limitations, and [KNOWN-ISSUES.md](KNOWN-ISSUES.md)
for unresolved findings. This is not a blanket security certification
or authorization for unrelated installations.

| Stage | Result |
|---|---|
| F-05 through F-08 | Packaging and build completed |
| F-09 | CI qualification and binary static audit passed |
| F-10 | Scoped preproduction qualification passed |
| F-11.1 through F-11.4 | Controlled upgrade and technical production acceptance passed |

| Finding | Disposition |
|---|---|
| RISK-064: Rijndael signed left-shift UB | Remediation verified in tested scope |
| RISK-065: Base64 signed left-shift UB | Remediation verified in tested scope |
| RISK-066: SPA timeout compatibility | Verified with explicit MAX_FW_TIMEOUT = 1800 on target |
| RISK-067: Static INPUT baseline assumption | Local firewall scripts corrected; cold boot verified |
| CI-F09 | CI control remediation verified |

RISK-067 is a local deployment integration issue, not an upstream
fwknop code defect. The legacy risk register below is a historical
snapshot; its individual entries have not all been independently
reconciled or closed. The timeout finding overlaps RISK-002.

## Historical development status (F-05 snapshot)

| Stage | Status |
|---|---|
| F-00: Upstream research | Complete |
| F-01: Target inventory | Complete |
| F-02: Fork and baseline | Complete |
| F-03: Static source audit | Reviewed with findings |
| F-04: Debian packaging audit | Conditional completion |
| F-05.1: Packaging skeleton | PASS |
| F-05.2: Initial Makefile validation | FAIL, repaired |
| F-05.2R1: Makefile whitespace repair | PASS |
| F-05.3: Static service policy | PASS |
| F-05.4: Documentation | Prepared |
| F-05.5: Packaging freeze | Pending |
| F-06: Build environment | Pending |
| F-07: GitHub Actions | Pending |
| F-08: First build | Pending |
| F-09: Binary package audit | Pending |
| F-10: Clean installation | Pending |
| F-11: Upgrade | Pending |
| F-12: Integration tests | Pending |
| F-13: Rollback | Pending |
| F-14: Production deployment | Not authorized |

## Risk classification

P0 denotes a production acceptance blocker.

P1 denotes a significant compatibility or security concern.

P2 denotes a lower-priority engineering concern.

These classifications do not represent CVSS scores.

## Historical risk register (F-05 snapshot)

| ID | Finding | Priority | Status |
|---|---|---|---|
| RISK-001 | Autoconf 2.69 compatibility | P0 | Patch prepared |
| RISK-002 | MAX_FW_TIMEOUT behavior | P0 | Open |
| RISK-003 | SPA interoperability | P1 | Runtime pending |
| RISK-004 | Digest cache migration | P0 | Runtime pending |
| RISK-005 | execvp environment handling | P1 | Open |
| RISK-006 | Maintainer script side effects | P0 | Package audit pending |
| RISK-007 | Existing firewall gate preservation | P0 | Open |
| RISK-008 | Non-portable upstream autogen.sh | P1 | Alternative selected |
| RISK-009 | Source authenticity | P1 | Partially verified |
| RISK-010 | Runtime and cache paths | P0 | Open |
| RISK-011 | libfko ABI | P0 | Static reference preserved |
| RISK-012 | Legacy random generator fallback | P1 | Open |
| RISK-013 | Replay cache initialization failure | P0 | Open |
| RISK-014 | Replay cache write failures | P0 | Open |
| RISK-015 | File permission enforcement | P1 | Open |
| RISK-016 | Sensitive memory zeroization | P2 | Open |
| RISK-017 | Firewall command exit status | P0 | Open |
| RISK-018 | Concurrent xtables access | P1 | Open |
| RISK-019 | Rule expiration scheduling | P1 | Open |
| RISK-020 | Stale ACCEPT rules after crash | P0 | Open |
| RISK-021 | NFQ versus PCAP packaging | P0 | Build validation pending |

## Packaging repair

The initial debian/rules file lacked required recipe tabs.

F-05.2R1 restored the leading whitespace on 22 lines.
No other packaging files were changed.

Corrected rules SHA-256:

    f34f2557ebd7bf96cf05ce0fc02c1893264014e6867e8ada86345be211615471

GNU Make parsed the corrected file successfully in dry-run mode.

The local Arch Linux host lacks dpkg-architecture.
The dry-run supplied the target multiarch value explicitly.

This does not constitute a Debian package build test.

## Required acceptance tests

- Successful Bionic compilation.
- ABI and ELF dependency inspection.
- Actual package conffile and permission inspection.
- Generated and legacy maintainer script review.
- Clean installation.
- Upgrade from the original Bionic packages.
- Valid and invalid SPA authorization.
- Replay protection across restarts and upgrades.
- Cache storage failure handling.
- Firewall rule expiration and cleanup.
- Concurrent firewall operations.
- Daemon failure and recovery.
- Network interface loss and recovery.
- Preservation of unrelated firewall rules.
- Controlled downgrade and re-upgrade.

All failure injection tests must run in an isolated environment.

## Historical acceptance decision (F-05 snapshot)

Development: GO.

Production deployment: NO-GO at that stage, before qualification.
The current scoped decision is recorded above.

Static review findings must not be reported as resolved
without appropriate evidence or an explicit risk disposition.
