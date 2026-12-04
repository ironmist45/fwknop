# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic validator tests; no fwknop execution."""

import json
import tempfile
import unittest
from pathlib import Path

from validate import (
    KEYS,
    RUNNERS,
    digest,
    validate_controls,
    validate_core,
    validate_thr,
    verify_manifest,
    write_manifest,
)


def summary(suites=1, tests=1, rc=0, **changes):
    fields = dict.fromkeys(KEYS, 0)
    fields.update(
        rc=rc,
        expected_suites=suites,
        registered_suites=suites,
        suites_run=suites,
        expected_tests=tests,
        registered_tests=tests,
        tests_run=tests,
        asserts=tests,
        tests_failed=rc,
        asserts_failed=rc,
        failure_records=rc,
    )
    fields.update(changes)
    return (
        "THR_RESULT " + " ".join(f"{k}={v}" for k, v in sorted(fields.items())) + "\n"
    )


class SummaryTests(unittest.TestCase):
    def test_pass(self):
        self.assertEqual(validate_thr(summary(), 0, 1, 1)["asserts"], 1)

    def test_fail(self):
        self.assertEqual(validate_thr(summary(rc=1), 1, 1, 1)["asserts_failed"], 1)

    def test_invalid(self):
        for text, rc in [
            ("", 0),
            (summary() * 2, 0),
            (summary(asserts=0), 0),
            (summary(tests_run=0), 0),
            (summary(api_rc=2), 0),
            (summary(rc=1), 0),
            (summary(asserts_failed=1), 0),
            (summary(tests_failed=2), 0),
            (summary() + "runtime error: bad\n", 0),
            (summary() + "THR_RESULT rc=0\n", 0),
            (summary(), 143),
            (summary(), 124),
            (summary().strip() + " rc=0\n", 0),
        ]:
            with self.subTest(text=text, rc=rc), self.assertRaises(ValueError):
                validate_thr(text, rc, 1, 1)


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "file").write_text("abc")
        write_manifest(self.root)

    def test_valid(self):
        self.assertEqual(verify_manifest(self.root), 1)

    def test_mutated(self):
        (self.root / "file").write_text("changed")
        with self.assertRaises(ValueError):
            verify_manifest(self.root)

    def test_extra(self):
        (self.root / "extra").touch()
        with self.assertRaises(ValueError):
            verify_manifest(self.root)

    def test_symlink(self):
        (self.root / "link").symlink_to("file")
        with self.assertRaises(ValueError):
            verify_manifest(self.root)

    def test_duplicate(self):
        path = self.root / "SHA256SUMS"
        path.write_text(path.read_text() * 2)
        with self.assertRaises(ValueError):
            verify_manifest(self.root)

    def test_traversal(self):
        (self.root / "SHA256SUMS").write_text(
            digest(self.root / "file") + "  ./../file\n"
        )
        with self.assertRaises(ValueError):
            verify_manifest(self.root)

    def test_package(self):
        (self.root / "unexpected.deb").touch()
        with self.assertRaises(ValueError):
            write_manifest(self.root)


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "metadata").mkdir()
        (self.root / "tests").mkdir()
        for directory in ("environment", "build", "reports"):
            (self.root / directory).mkdir()
        for path in (
            "environment/os-release",
            "environment/status",
            "environment/packages.tsv",
            "environment/toolchain.txt",
            "build/config.log",
            "build/config.status",
            "build/requested-flags.txt",
            "build/quilt-applied.txt",
            "build/debian-series",
            "build/THR_SHA256SUMS",
            "build/thr-series",
            "build/thr-patched-source.sha256",
            "reports/elf-sha256.txt",
        ):
            (self.root / path).write_text("synthetic evidence\n")
        (self.root / "build/config.h").write_text(
            "".join(
                f"#define {m} 1\n"
                for m in (
                    "HAVE_C_UNIT_TESTS",
                    "FIREWALL_IPTABLES",
                    "USE_LIBPCAP",
                    "USE_FILE_CACHE",
                    "HAVE_EXECVP",
                    "HAVE_LIBGPGME",
                )
            )
        )
        for name in ("dependencies", "quilt", "autoreconf", "configure", "compile"):
            for ext, text in (
                (".log", ""),
                (".log.command", "synthetic command\n"),
                (".log.exit", "0\n"),
            ):
                (self.root / "build" / (name + ext)).write_text(text)
        for name in list(RUNNERS) + ["libfko.so.3.0.0"]:
            (self.root / "reports" / (name + ".elf.txt")).write_text(
                "ELF Header:\n  Class: ELF64\n"
            )
        self.identities = {
            "PRODUCT_COMMIT": "a" * 40,
            "PRODUCT_SHA256": "b" * 64,
            "HARNESS_COMMIT": "c" * 40,
            "HARNESS_SHA256": "d" * 64,
        }
        for name, value in self.identities.items():
            (self.root / "metadata" / name).write_text(value + "\n")
        (self.root / "metadata/RUNNER_VERSION").write_text("1.0.1\n")
        self.result = {
            "schema_version": 1,
            "profile": "cunit",
            "mode": "thr",
            "stage": "complete",
            "exit_code": 0,
            "status": "COLLECTED",
            "release_qualified": False,
            "controls_status": "NOT_IMPLEMENTED",
        }
        for name, (suites, tests) in RUNNERS.items():
            self.write_runner(name, suites, tests, 0)
        self.finalize()

    def write_runner(self, name, suites, tests, rc):
        path = self.root / "tests" / (name + ".log")
        path.write_text(summary(suites, tests, rc))
        Path(str(path) + ".command").write_text("synthetic command\n")
        Path(str(path) + ".exit").write_text(str(rc) + "\n")
        Path(str(path) + ".validation").write_text(str(rc) + "\n")

    def finalize(self):
        (self.root / "result.json").write_text(json.dumps(self.result))
        (self.root / "TEST_EXIT_CODE").write_text(str(self.result["exit_code"]) + "\n")
        write_manifest(self.root)

    def check(self, rc=0):
        return validate_core(self.root, "cunit", "thr", rc, self.identities)

    def test_pass(self):
        self.assertEqual(self.check(), "CORE_PASS")

    def test_failure(self):
        self.write_runner("fwknopd_utests", 1, 1, 1)
        self.result.update(exit_code=1, status="FAIL_TEST")
        self.finalize()
        self.assertEqual(self.check(1), "FAIL_TEST")

    def test_identity(self):
        self.identities["HARNESS_COMMIT"] = "e" * 40
        with self.assertRaises(ValueError):
            self.check()

    def test_exit_mismatch(self):
        with self.assertRaises(ValueError):
            self.check(1)

    def test_incomplete(self):
        self.result["stage"] = "compile"
        self.finalize()
        with self.assertRaises(ValueError):
            self.check()

    def test_missed_failure(self):
        self.write_runner("fwknopd_utests", 1, 1, 1)
        self.finalize()
        with self.assertRaises(ValueError):
            self.check()


class ControlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.core_sha = "f" * 64
        self.put("cunit-control-build", 0)
        for mode, rc in (("pass", 0), ("fail", 1)):
            self.put("cunit-" + mode, rc, summary(rc=rc))
        for mode in ("empty", "overflow", "duplicate"):
            self.put("cunit-" + mode, 2, summary(rc=2, registration_rc=1, tests_run=0))
        self.put("cunit-zero-asserts", 2, summary(rc=2, asserts=0))
        self.put("process-signal", 143)
        self.put("process-timeout", 124)

    def put(self, name, rc, text=""):
        (self.root / (name + ".log")).write_text(text)
        (self.root / (name + ".exit")).write_text(str(rc) + "\n")
        (self.root / (name + ".command.json")).write_text('["synthetic command"]\n')

    def finalize(self, profile):
        (self.root / "result.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "profile": profile,
                    "status": "CONTROLS_PASS",
                    "exit_code": 0,
                    "error": None,
                    "core_manifest_sha256": self.core_sha,
                }
            )
        )
        write_manifest(self.root)

    def check(self, profile):
        self.finalize(profile)
        return validate_controls(self.root, profile, 0, self.core_sha)

    def test_cunit(self):
        self.assertEqual(self.check("cunit"), "CONTROLS_PASS")

    def test_timeout_missing(self):
        self.put("process-timeout", 0)
        with self.assertRaises(ValueError):
            self.check("cunit")

    def test_assertion_missing(self):
        self.put("cunit-fail", 0, summary())
        with self.assertRaises(ValueError):
            self.check("cunit")

    def test_core_binding(self):
        self.finalize("cunit")
        with self.assertRaises(ValueError):
            validate_controls(self.root, "cunit", 0, "e" * 64)

    def test_asan(self):
        self.put("sanitizer-control-build", 0)
        self.put("sanitizer-clean", 0)
        self.put(
            "sanitizer-overflow", 86, "ERROR: AddressSanitizer: heap-buffer-overflow"
        )
        self.put("sanitizer-leak", 87, "ERROR: LeakSanitizer: detected memory leaks")
        self.assertEqual(self.check("asan"), "CONTROLS_PASS")
        self.put("sanitizer-leak", 87, "unrelated error")
        with self.assertRaises(ValueError):
            self.check("asan")

    def test_ubsan(self):
        self.put("sanitizer-control-build", 0)
        self.put("sanitizer-clean", 0)
        self.put("sanitizer-overflow", 1, "runtime error: signed integer overflow")
        self.assertEqual(self.check("ubsan"), "CONTROLS_PASS")

    def test_fiu(self):
        self.put("fiu-control-build", 0)
        self.put("fiu-cycle", 0, "FIU_CONTROL clean=1 injected=1 reset=1\n")
        self.assertEqual(self.check("fiu"), "CONTROLS_PASS")

    def test_coverage(self):
        self.put("coverage-control-build", 0)
        self.put("coverage-executed", 0)
        self.put("coverage-gcov", 0, "Lines executed:75.00% of 4\n")
        (self.root / "coverage-data.json").write_text(
            '{"gcno":"control.gcno","gcda":"control.gcda"}'
        )
        for name in ("control.gcno", "control.gcda"):
            (self.root / name).write_bytes(b"synthetic")
        (self.root / "control.c.gcov").write_text("        1:    3:    return 0;\n")
        self.assertEqual(self.check("coverage"), "CONTROLS_PASS")


if __name__ == "__main__":
    unittest.main()
