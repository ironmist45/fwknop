# F-09.2.4.5 — Controls and validators (candidate 1.0.1)

Product baseline: 9c2f6ab7b1a22b3d56f369c30331b35c50407704.
Core runner: test-bionic 1.0.2. No changes to its existing evidence or exit contract.

## Layout

- `controls/cunit-control.c`: positive, failing assertion, empty suite, capacity overflow, duplicate test, and zero assertions; links the actual THR helper from the patched source tree.
- `controls/sanitizer-control.c`: clean, heap overflow, leak (ASan), signed overflow (UBSan). Intentionally faulty, test-only processes. Never deploy.
- `controls/fiu-control.c`: clean/injected/reset in a standalone libfiu test. Does not establish fault handling inside fwknop.
- `controls/coverage-control.c`: executed data and gcov report check.
- `validators/run-controls.py`: separate bounded control execution and output in `/work/control-out`, linked to SHA256 of `/work/out/SHA256SUMS`.
- `validators/validate.py`: independently verify core/control manifests, identity, build evidence, result counters and expected control outcomes. It is not a cryptographic signature or proof against a malicious harness.
- `validators/test_validate.py`: synthetic unittest regression suite; no product execution.

## Invocation (future CI, not on the host or production)

After `test-bionic.sh PROFILE thr` completes and the source workspace exists, run in the same isolated Bionic container (even if core tests returned 1, where possible):

```sh
python3 -B /work/test-build/harness/ci/test-support/validators/run-controls.py PROFILE
```

Keep `/work/out` immutable and extract `/work/control-out` separately. Use the actual observed exit statuses of both processes, never substitute 0. The host validator is invoked as:

```sh
python3 -B ci/test-support/validators/validate.py CORE_DIR PROFILE thr CORE_EXIT PRODUCT_COMMIT PRODUCT_SHA256 HARNESS_COMMIT HARNESS_SHA256 --controls CONTROL_DIR --controls-exit CONTROL_EXIT
```

For raw CUnit use mode `raw`, without control arguments. `RAW_OBSERVATION` is not a pass. Without control arguments the validator only evaluates core evidence. A successful THR core and controls check is still not production authorization; host container inspection, image provenance, run completion, and regression coverage remain separate gates. Missing evidence, incomplete execution, invalid manifests, mismatched exits, missing diagnostic markers, unexpected sanitizer output in clean controls, and zero assertions are non-pass. Sanitizer findings in product output require triage; the core runner currently classifies these as infrastructure/non-pass, not automatically FAIL_PRODUCT.

Controls use requested hardening flags, explicit sanitizer flags, and separate executables. Sanitizer negative tests use O0 to retain deliberate faults. They demonstrate tool behavior, not instrumentation of every product function. Product ELF checks are independent. Coverage is not a minimum-percentage gate. FIU tests of real product functions, Perl runner remediation, and integration VM checks remain pending.

## Local checks before freezing

Run Ruff format on the three Python files in a temporary copy, then Ruff check and format --check, then unittest. Compute final source SHA256 only after formatting. No unrelated files are formatted. Python is restricted to syntax compatible with 3.6; actual target execution remains required. Run CUnit/FIU controls only in the isolated container.

Assistant-side checks: 24 synthetic unittest methods passed (including 13 malformed THR cases as subtests); Python 3.6 grammar parse passed; standalone GCC 14.2 ASan clean=0, heap overflow=87 and leak=87 with expected diagnostics, UBSan clean=0 and signed overflow=1, gcov executed lines=75% of 4 for the control only. CUnit and libfiu headers unavailable here, no full Bionic build or real fwknop test executed. Ruff not available here; formatting and lint are required before final local installation.

## R1 lint remediation

Removed unnecessary shebangs (invoke with python3 -B, mode 0644), sorted imports, made subprocess check=False explicit, replaced legacy string formatting, keyword-only dict constructors, constant split and regex aliases. No changes to the control C sources, expected outcomes, or core runner contract. All 24 synthetic unittest methods rerun successfully after these edits; Python 3.6 grammar parse repeated. Ruff 0.17.6 formatting and lint remain required on Arch before final source hashes.

## CI qualification repair

Run 47381802305: prebuild `libfko.la` before `lib/all`; collect core failure evidence when controls are NOT_RUN; normalize only the disabled/default OomKillDisable representation (false/null/absent). No positive result is permitted without executed controls in THR mode. The runner version check and its test fixture are updated to 1.0.2.
