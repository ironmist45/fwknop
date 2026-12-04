# F-09.2.4.3 — Test Harness Remediation (THR-01–03)

Original product baseline: `9c2f6ab7b1a22b3d56f369c30331b35c50407704`.
Current qualification baseline: `619237da75417a23ea244fe87042054c2045b887` (bionic2). The three THR patches and all seven expected patched source hashes were verified unchanged in R3.11.

Apply the patches in `series` order only to an isolated test source copy. Do not add them to `debian/patches/series` or modify tracked upstream files. The expected upstream counts are 6/27, 1/2, 1/1 suites/tests. The shared runner emits one `THR_RESULT` record and exits 0 for pass, 1 for test failure, 2 for harness error. Any other process status, missing/malformed record, or sanitizer report must be evaluated by the outer runner; a test failure is not automatically a product defect. Counts are read before cleanup. Registration errors are sticky and rejected; registry cleanup is owned by the runner. Server fixture frees all three lists even on setup failure. No assertions were weakened or removed.

Static patch applicability and reverse byte equality were verified against the F-09.2.2 evidence archive. Real CUnit build and controls on Ubuntu 18.04 remain pending. THR-04–07 are not included.
