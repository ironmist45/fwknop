# F-09.2.4.5 — Controls and validators (candidate 1.0.1)

Product baseline: 947bc32b97d2c787f4a41fcecf90b2f74943550c (bionic3).
Core runner: test-bionic 1.0.6. See R2, R3, R4 and R5 contracts below.

## Layout

- `controls/cunit-control.c`: positive, failing assertion, empty suite, capacity overflow, duplicate test, and zero assertions; links the actual THR helper from the patched source tree.
- `controls/sanitizer-control.c`: clean, heap overflow, allocation/free and intentional leak (ASan), signed overflow (UBSan). Intentionally faulty, test-only processes. Never deploy.
- `controls/fiu-control.c`: clean/injected/reset in a standalone libfiu test. Does not establish fault handling inside fwknop.
- `controls/coverage-control.c`: executed data and gcov report check.
- `validators/run-controls.py`: separate bounded control execution and output in `/work/control-out`, linked to SHA256 of `/work/out/SHA256SUMS`.
- `validators/validate.py`: independently verify core/control manifests, identity, build evidence, result counters and expected control outcomes. It is not a cryptographic signature or proof against a malicious harness.
- `validators/test_validate.py`: synthetic unittest regression suite; no product execution.

## Invocation (future CI, not on the host or production)

After `test-bionic.sh PROFILE thr` completes and the source workspace exists, run in the same isolated Bionic container (even if core tests returned 1 or 3):

```sh
python3 -B /work/test-build/harness/ci/test-support/validators/run-controls.py PROFILE
```

Keep `/work/out` immutable and extract `/work/control-out` separately. Use the actual observed exit statuses of both processes, never substitute 0. The host validator is invoked as:

```sh
python3 -B ci/test-support/validators/validate.py CORE_DIR PROFILE thr CORE_EXIT PRODUCT_COMMIT PRODUCT_SHA256 HARNESS_COMMIT HARNESS_SHA256 --controls CONTROL_DIR --controls-exit CONTROL_EXIT
```

For raw CUnit use mode `raw`, without control arguments. `RAW_OBSERVATION` is not a pass. Without control arguments the validator only evaluates core evidence. A successful THR core and controls check is still not production authorization; host container inspection, image provenance, run completion, and regression coverage remain separate gates. Missing evidence, incomplete execution, invalid manifests, mismatched exits, missing diagnostic markers, unexpected sanitizer output in clean controls, and zero assertions are non-pass. Confirmed profile-specific sanitizer findings with nonzero ordinary exits are FAIL_SANITIZER (3); incomplete or ambiguous evidence remains infrastructure/non-pass.

Controls use requested hardening flags, explicit sanitizer flags, and separate executables. Sanitizer negative tests use O0 to retain deliberate faults. They demonstrate tool behavior, not instrumentation of every product function. Product ELF checks are independent. Coverage is not a minimum-percentage gate. FIU tests of real product functions, Perl runner remediation, and integration VM checks remain pending.

## Local checks before freezing

Run Ruff format on the three Python files in a temporary copy, then Ruff check and format --check, then unittest. Compute final source SHA256 only after formatting. No unrelated files are formatted. Python is restricted to syntax compatible with 3.6; actual target execution remains required. Run CUnit/FIU controls only in the isolated container.

Assistant-side checks: 24 synthetic unittest methods passed (including 13 malformed THR cases as subtests); Python 3.6 grammar parse passed; standalone GCC 14.2 ASan clean=0, heap overflow=87 and leak=87 with expected diagnostics, UBSan clean=0 and signed overflow=1, gcov executed lines=75% of 4 for the control only. CUnit and libfiu headers unavailable here, no full Bionic build or real fwknop test executed. Ruff not available here; formatting and lint are required before final local installation.

## R1 lint remediation

Removed unnecessary shebangs (invoke with python3 -B, mode 0644), sorted imports, made subprocess check=False explicit, replaced legacy string formatting, keyword-only dict constructors, constant split and regex aliases. No changes to the control C sources, expected outcomes, or core runner contract. All 24 synthetic unittest methods rerun successfully after these edits; Python 3.6 grammar parse repeated. Ruff 0.17.6 formatting and lint remain required on Arch before final source hashes.

## CI qualification repair

Run 47381802305: prebuild `libfko.la` before `lib/all`; collect core failure evidence when controls are NOT_RUN; normalize only the disabled/default OomKillDisable representation (false/null/absent). No positive result is permitted without executed controls in THR mode. The runner version check and its test fixture are updated to 1.0.2.


## R2 — CI-F07 / CI-F08 (runner 1.0.3)

ASan allocation probes run with `detect_leaks=0` only for configure. Both allocation probes must report yes and config.h must not redirect malloc/realloc to replacements. Test commands explicitly record `detect_leaks=1:halt_on_error=1`. UBSan test commands explicitly record halt/stacktrace options. Controls retain their original independent sanitizer settings.

Core runner exit 3 means at least one profile-matched sanitizer diagnostic with an ordinary nonzero process exit, with all other runner results structurally valid or independently classified as sanitizer failures. Bare DEADLYSIGNAL, unexpected sanitizer profiles, zero exits with diagnostics, and signal/timeout exits are not promoted to confirmed findings. Timeout and invalid evidence take precedence over a finding; a finding takes precedence over an ordinary assertion failure. Each runner records its classification in `.validation` (3 for a confirmed finding, independent of the actual process exit).

The host recomputes classifications from raw logs, checks aggregate status, validates independently executed controls and returns 3 for a confirmed core finding with valid controls. Workflow gates remain non-pass on every nonzero validator exit. The frozen bionic1 product and THR series remain unchanged; RISK-064 belongs to bionic2 product quilt series.

## R3 — CI-F09 (runner 1.0.4)

Diagnostic run 47403205280 reproduced the original silent leak control 10/10; the separate noinline allocation function (variant A) and pthread alternative (variant B) each reported a 32-byte leak 10/10 and completed allocation/free 10/10 without diagnostics. Variant A is selected to avoid additional threads or dependencies. The reachability mechanism is experimentally supported, not directly traced.

ASan controls require independent clean, heap overflow, allocation/free and leak processes. The free and leak modes use the same noinline allocation helper. Both require exact recorded mode commands; free requires exit 0 and empty output. Leak requires exit 87, exactly one LeakSanitizer error, one direct 32-byte object and the matching 32-byte/one-allocation summary, with no competing runtime diagnostics. Missing or contradictory evidence remains CONTROLS_FAIL. ASan/LSan options, GCC flags, UBSan controls, product baseline, THR series and container isolation are unchanged. Integration qualification requires a new complete Bionic CI matrix; diagnostic evidence alone is not production authorization.

## R4 — RISK-064 qualification (runner 1.0.5)

At R4 the product was bionic2; the original bionic1 and CI-F09 evidence remain historical. After Debian and optional THR patches and configuration, before compilation, every profile hashes lib/rijndael.c and compares the result to the accepted isolated source digest. The resulting build/rijndael-source.sha256 is covered by the core evidence manifest. The host validator requires its exact digest and path, including for raw observations. This checks evidence consistency, not a proof against a malicious harness. No control outcomes, sanitizer classification rules, THR patches or isolation requirements are changed. Full Bionic qualification remains pending.

## R5 — RISK-065 qualification (runner 1.0.6)

Bionic2 run 47423709582 attempt 1 passed the six AES tests under UBSan but detected signed left-shift UB in b64_decode(). Bionic3 retains the Rijndael patch and adds the unsigned Base64 accumulator fix. Before compilation the runner records build/base64-source.sha256 and checks the accepted mode-specific digest (raw product or THR-patched source). The host validator checks the exact record for the declared mode; both directions of raw/THR substitution are rejected. The seven-entry THR source manifest changes only the Base64 digest. Strict sanitizer settings, controls, THR patches and isolation are unchanged. Full Bionic qualification remains pending.
