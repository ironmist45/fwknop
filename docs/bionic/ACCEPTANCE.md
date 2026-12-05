# bionic3 qualification record

Decision date: 2026-12-05.

**Scoped technical acceptance: PASS.** This record describes the
qualified local backport, not an official Ubuntu or upstream release.
It does not establish absence of other defects.

## Immutable source and artifact references

- Package version: `2.6.11-0+local.bionic3` (amd64).
- Accepted packaging/source commit: `947bc32b97d2c787f4a41fcecf90b2f74943550c`.
- Test harness commit: `39810c4c6ae891e54ddfdbf792dcfa13e5ca91f3`.
- Runtime harness commit: `73bd8f38e6c47a929acf44bb3f8ca4f85a7fbada`.
- Source release tag name: `2.6.11-0+local.bionic3`.

| Evidence | Reference |
|---|---|
| F-09 six-job CI qualification | Actions run 47429758984 |
| F-09 production build | Actions run 47432281735, artifact 15891689060 |
| F-10 isolated SPA and firewall tests | Actions run 47451501069 |
| F-10 two-package upgrade/downgrade | Actions run 47454414031 |
| F-11 target technical acceptance | 2026-12-05 |

The accepted production pair (SHA-256):

```text
69904ff50824ed478ec1ed3dcd105c4c48b8edeec554ca61c27e919dfd303e99  fwknop-server_2.6.11-0+local.bionic3_amd64.deb
6ebd610712884058fd617da807b6cef8546f58f739a51f434ddad0347736456c  libfko3_2.6.11-0+local.bionic3_amd64.deb
```

The accepted rollback pair (SHA-256):

```text
314a0bdb75563cc818e80edf6daa870047f1332b4d149336bdc49f2d8487875d  fwknop-server_2.6.9-2_amd64.deb
1ae7c6fd646ac2e1c071c7362512ccfdddddc4ea3706e118d642385768b7dde9  libfko3_2.6.9-2_amd64.deb
```

## Qualification results

- Six CI jobs passed, including ASan, UBSan, coverage, raw and
  enhanced CUnit, and fault-injection configurations. The enhanced
  CUnit result was 8 suites, 30 tests and 175 assertions.
- Binary audit: 69 exported symbols unchanged relative to bionic1;
  libfko.so.3 SONAME retained; maximum GLIBC symbol requirement 2.15;
  production ELF hardening checked. No sanitizer runtime in
  production binaries.
- Isolated Bionic clean installation and stock upgrade passed.
  The two-package downgrade preserved unrelated package inventory,
  restored conffiles, and rejected cross-version replay in both
  directions. Valid/invalid/stale SPA and rule expiration were
  exercised in isolated runtime testing.
- Actual target: Ubuntu 18.04.6, Linux 4.15.0-263-generic,
  systemd 237, iptables 1.6.1. Only the server and runtime library
  packages were upgraded. Running ELF and current ESM libgpgme
  mapping were verified.
- Target local conffiles preserved except the intentional timeout
  migration. Persistent digest cache retained and appended.
- Initial cold boot exposed RISK-067 in local firewall scripts.
  Remediation passed 652 positive and 11 negative isolated
  validator tests, runtime recovery and a subsequent automatic boot.
- After the successful boot, all nine checked services/timers
  were active, systemd reported running with zero failed units,
  firewall structure matched the expected policy, and a fresh SPA
  rule was installed for 1800 seconds. Authorized packets passed.
  The previous cache prefix remained byte-identical.
- Final target checks verified the accepted ELF hashes, modified
  conffiles against approved copies, both firewall script hashes,
  current runtime library mappings, and 15 backup manifest entries.
  Nginx configuration and local TLS hostname/trust checks passed.

## Scope boundaries

Only the tested target and the isolated scenarios above are covered.
No production downgrade, deliberate replay injection on production,
or exhaustive concurrent firewall failure testing was performed.
The final technical log alone does not establish end-to-end Xray or
MTProto application availability. QEMU/KVM testing was omitted by
agreement; the actual legacy target was tested instead.

See [KNOWN-ISSUES.md](KNOWN-ISSUES.md) for residual issues and
authentication limitations. Raw operational evidence and secrets
remain outside the public repository. Subsequent documentation
changes must not be used to relabel or replace the accepted binaries.
