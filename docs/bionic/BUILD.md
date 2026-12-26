# Building fwknop for Ubuntu 18.04 LTS

## Bionic5 · Final CI / Финальная сборка

**English.** The final workflow runs on `backport/bionic` in this fork.
It checks ancestry and the diff against Build 51, builds five packages
at `2.6.11-0+local.bionic5` and repeats T22 against published Build 37.
Check `packages/cache-cli.status`, `runner/transition.status` and
`runner/transition.log`. A successful job still requires independent
[artifact verification](PROVENANCE.md). CI does not publish releases.

**Русский.** Финальная сборка запускается в `backport/bionic` этого форка.
CI проверяет происхождение и отличия от Build 51, собирает пять пакетов
версии `2.6.11-0+local.bionic5` и повторяет T22 с опубликованной Build 37.
Сверьте `packages/cache-cli.status`, `runner/transition.status` и
`runner/transition.log`. После успешной сборки нужна независимая
[проверка артефактов](PROVENANCE.md). CI не публикует релизы.

## Bionic4 archive / Архив Bionic4

## Status

The fork published [`2.6.11-0+local.bionic4`](https://github.com/ironmist45/fwknop/releases/tag/2.6.11-0%2Blocal.bionic4) on 19 December 2026.
[Build 37](https://github.com/ironmist45/fwknop/actions/runs/49393009068)
used commit `4c24e32b3a470e8cf25713fa4232ccd9609c16f5`.
Use the [release checksums](https://github.com/ironmist45/fwknop/releases/download/2.6.11-0%2Blocal.bionic4/SHA256SUMS) to distinguish these
packages from other builds with the same version. See [test coverage](../../TESTING.md#english).

**Русский.** 19 декабря 2026 года опубликован релиз Bionic4 (Build 37).
У нескольких сборок совпадает номер версии. Сверяйте контрольные суммы с
файлом `SHA256SUMS` из релиза. См. [результаты испытаний](../../TESTING.md#русский).

## Previous qualification

The original bionic3 artifacts passed build and scoped qualification.
The accepted source and artifact identities are recorded in
[ACCEPTANCE.md](ACCEPTANCE.md). Subsequent documentation commits
do not change the identity of those artifacts.

For the subsequent M07 development branch, see
[M07-P02.2-K13.md](M07-P02.2-K13.md) for the scoped numeric
foundation qualification and four-patch source reconciliation.
That record does not change bionic3 acceptance or authorize a new release.

## Target environment

- Ubuntu 18.04.6 LTS (Bionic).
- Architecture: amd64.
- glibc: 2.27.
- GCC: 7.
- Autoconf: 2.69.
- Debhelper compatibility level: 10.
- Package version: 2.6.11-0+local.bionic4.

## Source baseline

Upstream fwknop 2.6.11:

    d62c26cf2329dd337ec31e86ee3f0294432e3f3a

The Debian packaging is based on version 2.6.9-2.

One upstream compatibility patch is included:

    7605573040604cf899fee4fff21fa0c6e6bc5c37

This patch fixes an empty AS_IF branch with Autoconf 2.69.

The bionic2 remediation, retained in bionic3, includes:

    0002-fix-rijndael-signed-left-shift.patch

This local patch fixes undefined signed left shifts in
Rijndael (RISK-064) by converting byte operands to uint32_t
before the affected shifts.

The six AES tests passed under UBSan on Bionic in run
47423709582, attempt 1. The overall bionic2 matrix remained
non-pass because UBSan detected a separate Base64 defect.

The bionic3 release added the following fix.

    0003-fix-base64-signed-left-shift.patch

This patch uses an unsigned accumulator in b64_decode()
to eliminate the confirmed signed-shift UB (RISK-065).
Isolated regression passed with 529 independent vectors.

The bionic3 six-job qualification matrix passed (run 47429758984).
The production build passed (run 47432281735); the artifact was
subsequently subjected to a binary static audit. See ACCEPTANCE.md
and KNOWN-ISSUES.md.

The bionic4 packaging adds `0004-fix-cunit-library-build-dependency.patch`
for the separate CUnit build.

## CI qualification for bionic4

The build workflow enables `FWKNOP_QUALIFY_AUDIT=1` on both
`backport/bionic` and `audit/bionic4-warning-remediation`. It compares the
five packages with the [bionic4 policy](../../ci/bionic4/package-policy.txt),
checks ELF hardening and runs model, product, sanitizer and CUnit tests.
Review `wextra-warnings.txt` from the separate warning build. The workflow
checks that representative compile commands include `-Wextra`.

CI compiles the network namespace test with `--build-only`. To run it
against the kernel, use `FWKNOP_TEST_NETNS=1 bash lab/run-bionic.sh` in a
clean Bionic guest checkout. Build 37 was published without a final VM run.

Record the Actions run ID, attempt, source SHA and package hashes.

### Reading the CI summary (build script 1.3.0)

The two package builds can report zero Automake tests. The separate
CUnit configuration runs the server Automake tests and three CUnit
binaries. See `packages/cunit.log` for the counts. This workflow does
not run Debian autopkgtest.

Each model suite runs 16 model binaries and 35 synthetic mutants.
The suite label selects the standard for the model binaries. The
mutation scripts retain their own compiler flags. An expected rejection
requires SIGABRT and the exact assertion location and expression in
`lab/models/expected-assertions.tsv`. Plan cases also check their own
diagnostic. Review changes to test locations before updating the catalog.
Child status 134 is the shell representation of SIGABRT. The checking
script must still exit zero.

Lintian checks all five binary packages with `--show-overrides`.
The summary lists active errors (E), warnings (W), informational tags (I)
and applied overrides (O). See `packages/lintian-summary.txt` and the
individual `packages/lintian-*.log` files.

The only accepted exceptions belong to fwknop-server. Two retain mode
0600 on access.conf and fwknopd.conf. The bionic4 reference in
`ci/bionic4/package-policy.txt` pins the native unit path and permissions,
the three migration script hashes and the remaining conffiles. CI also
compares the packaged unit with its source and rejects a direct lsb-base
dependency. The bionic3 reference remains available for older packages.
The build independently checks the
packaged declarations and the observed tags against the exact CI list.
Order is immaterial. Missing, duplicate or unexpected overrides, active
errors and tool failures fail the build. Active warnings or unfamiliar
diagnostics require review and block CI readiness. Informational tags
alone do not block readiness.

`PASS WITH OVERRIDES` accepts only this local policy. It does not imply
full Debian Policy compliance or grant release approval.

The build regenerates the Info manual from Texinfo and
compares it with the build output and the copy in libfko3-dev.

`runner/build-diff.txt` compares Git paths and package SHA-256 records
with the previous successful run on this branch. An unavailable archive
leaves the comparison incomplete. Changed package bytes can reflect build
metadata alone. The comparison is informational.

`packages/test-summary.txt` records the container checks. CI readiness
covers those checks only. The build-time `NOT READY` message predates the
separate Docker run and publication decision. The [release record](PROVENANCE.md#bionic4)
identifies the published files. Deployment still requires a target-specific review.

## Daemon startup message

The startup message includes the upstream version. Bionic CI builds also
include the workflow run number and the first 12 characters of the source
SHA. Verify the startup message in the VM.

    Starting fwknopd 2.6.11 (build #<run-number> commit <short-sha>)

Builds without CI metadata log only the name and version.

    Starting fwknopd 2.6.11

## Client version

Both `fwknop -V` and `fwknop --version` print the client and protocol
versions on separate lines. Bionic CI checks both forms against the
packaged client and library with a private home directory.

    fwknop client 2.6.11 (build #<run-number> commit <short-sha>)
    FKO protocol version 3.0.0

Without CI metadata the first line reads `fwknop client 2.6.11`.

## Build architecture

The GitHub Actions workflow uses a modern Linux runner
to build packages inside an Ubuntu 18.04 amd64 container.

The Bionic container supplies the target compiler, libraries,
Autotools and Debian packaging tools.

Build dependencies must be obtained from authenticated repositories.

Package compilation must not require production credentials,
production configuration or access to a production VPS.

The build must use an isolated writable source tree.
The checked-out repository must remain unchanged.

## Build profile

- Client and server enabled.
- PCAP capture retained.
- NFQ capture disabled.
- UDP server mode disabled.
- GPGME enabled.
- File-based replay digest cache enabled.
- iptables backend retained.
- Debian hardening flags enabled.
- Python and Perl bindings excluded.

## Expected binary packages

- fwknop-server
- fwknop-client
- libfko3
- libfko3-dev
- libfko-doc

Automatically generated debug symbol packages may also be produced.

## Build acceptance criteria

- Successful build using the Bionic toolchain.
- No unknown configure options.
- Expected configuration macros enabled.
- Successful applicable upstream tests.
- No unresolved shared-library dependencies.
- No GLIBC symbol requirements newer than 2.27.
- Correct package names, versions and architectures.
- Preserved libfko.so.3 SONAME and public ABI.
- Complete and reviewed package contents.
- SHA-256 manifest for all published artifacts.

Sanitizer and CUnit builds are separate test configurations.
They must not replace the production build profile.

A successful compilation alone does not authorize deployment.
