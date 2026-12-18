# bionic3 known issues and residual scope

Recorded 2026-12-05. These entries are not claims of exploitability.

| Item | Disposition |
|---|---|
| 25 format-truncation warnings | Review individual call sites and establish actual impact in next cycle |
| 3 libtool warnings | Investigate build tooling |
| 1 libfko3-dev shlibs:Depends warning | Review packaging substitution |
| Dangling server documentation README symlink | Packaging correction candidate |
| No generated service lifecycle maintainer scripts | Intentional local packaging policy; review install/removal implications |
| Local firewall LOG position | First on initialization; may be displaced by later fail2ban insertions |
| Concurrent/partial firewall initialization | Not exhaustively qualified |
| Source authentication | Stock .dsc signature not independently verified; upstream signing-key trust remains unresolved |
| Full legacy risk register | Requires individual reconciliation against evidence |
| QEMU/KVM | Omitted; actual production kernel/systemd verified instead |

The 29 build warnings were observed in the inherited build baseline
and remained unchanged in the accepted build. Counts are diagnostic
occurrences, not necessarily distinct defects. Do not suppress
compiler diagnostics merely to obtain a warning-free build.

RISK-064, RISK-065, RISK-066 and RISK-067 have verified remediation
within the scope recorded in [ACCEPTANCE.md](ACCEPTANCE.md). No CVE
or practical exploitability claim is made for the two C defects.
RISK-067 concerns local deployment integration, not the distributed
fwknop source patch set.

Future changes should use a separate development baseline, targeted
patches and regression tests, then a new package version if justified.
Do not rebuild or overwrite the accepted bionic3 artifact set.
