# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic validator tests; no fwknop execution."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from validate import (
    KEYS,
    RUNNERS,
    classify_runner,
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


class SanitizerClassificationTests(unittest.TestCase):
    def test_confirmed(self):
        for profile, text in (
            ("asan", "==123==ERROR: AddressSanitizer: heap-buffer-overflow"),
            ("asan", "==123==ERROR: LeakSanitizer: detected memory leaks"),
            ("ubsan", "  Test: aes ...rijndael.c:328:24: runtime error: left shift"),
        ):
            with self.subTest(profile=profile, text=text):
                self.assertEqual(classify_runner(text, 1, 1, 1, profile), 3)

    def test_unconfirmed(self):
        for profile, text, rc in (
            ("asan", "AddressSanitizer:DEADLYSIGNAL", 1),
            ("asan", "ERROR: AddressSanitizer: out of memory", 1),
            ("asan", "ERROR: AddressSanitizer: heap-buffer-overflow", 0),
            ("asan", "ERROR: AddressSanitizer: heap-buffer-overflow", 139),
            ("asan", "ERROR: AddressSanitizer: heap-buffer-overflow", 124),
            ("ubsan", "runtime error: missing location", 1),
            ("asan", "x.c:1:2: runtime error: signed overflow", 1),
            ("ubsan", "ERROR: LeakSanitizer: detected memory leaks", 1),
            ("cunit", "x.c:1:2: runtime error: signed overflow", 1),
            ("ubsan", "", 1),
        ):
            with self.subTest(profile=profile, text=text, rc=rc):
                self.assertEqual(classify_runner(text, rc, 1, 1, profile), 2)

    def test_clean_and_assertion_failure(self):
        for profile in ("asan", "ubsan", "cunit"):
            for rc in (0, 1):
                with self.subTest(profile=profile, rc=rc):
                    self.assertEqual(
                        classify_runner(summary(rc=rc), rc, 1, 1, profile), rc
                    )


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
        (self.root / "build/rijndael-source.sha256").write_bytes(
            b"9f079739c11af72edf11fdc697a8396bb42e7b80ba1503fd7b5a80d7e8b12531  lib/rijndael.c\n"
        )
        (self.root / "build/base64-source.sha256").write_bytes(
            b"2363d946c756a08f442e92c7ab80a0216de7518a943c136864c8cff996dbf29e  lib/base64.c\n"
        )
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
        (self.root / "metadata/RUNNER_VERSION").write_text("1.0.6\n")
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

    def test_rijndael_missing(self):
        (self.root / "build/rijndael-source.sha256").unlink()
        self.finalize()
        with self.assertRaisesRegex(ValueError, "Missing build evidence"):
            self.check()

    def test_rijndael_wrong_hash(self):
        (self.root / "build/rijndael-source.sha256").write_bytes(
            b"0" * 64 + b"  lib/rijndael.c\n"
        )
        self.finalize()
        with self.assertRaisesRegex(ValueError, "Unexpected Rijndael source hash"):
            self.check()

    def test_rijndael_wrong_path(self):
        path = self.root / "build/rijndael-source.sha256"
        path.write_bytes(path.read_bytes().replace(b"lib/rijndael.c", b"lib/other.c"))
        self.finalize()
        with self.assertRaisesRegex(ValueError, "Unexpected Rijndael source hash"):
            self.check()

    def test_rijndael_extra_record(self):
        path = self.root / "build/rijndael-source.sha256"
        path.write_bytes(path.read_bytes() * 2)
        self.finalize()
        with self.assertRaisesRegex(ValueError, "Unexpected Rijndael source hash"):
            self.check()

    def test_raw_rijndael_gate(self):
        self.result.update(mode="raw", status="RAW_COLLECTED")
        (self.root / "build/base64-source.sha256").write_bytes(
            b"7af679347ff40ffc020bb12cbc70900a5acdd573ccd09e83c93deb9b8e8fe4ba  lib/base64.c\n"
        )
        self.finalize()
        self.assertEqual(
            validate_core(self.root, "cunit", "raw", 0, self.identities),
            "RAW_OBSERVATION",
        )
        (self.root / "build/rijndael-source.sha256").unlink()
        self.finalize()
        with self.assertRaisesRegex(ValueError, "Missing build evidence"):
            validate_core(self.root, "cunit", "raw", 0, self.identities)

    def test_old_runner_version(self):
        for version in ("1.0.4", "1.0.5"):
            with self.subTest(version=version):
                (self.root / "metadata/RUNNER_VERSION").write_text(version + "\n")
                self.finalize()
                with self.assertRaisesRegex(ValueError, "Unexpected runner version"):
                    self.check()

    def test_base64_missing(self):
        (self.root / "build/base64-source.sha256").unlink()
        self.finalize()
        with self.assertRaisesRegex(ValueError, "Missing build evidence"):
            self.check()

    def test_base64_wrong_hash(self):
        (self.root / "build/base64-source.sha256").write_bytes(
            b"0" * 64 + b"  lib/base64.c\n"
        )
        self.finalize()
        with self.assertRaisesRegex(ValueError, "Unexpected Base64 source hash"):
            self.check()

    def test_base64_wrong_path(self):
        path = self.root / "build/base64-source.sha256"
        path.write_bytes(path.read_bytes().replace(b"lib/base64.c", b"lib/other.c"))
        self.finalize()
        with self.assertRaisesRegex(ValueError, "Unexpected Base64 source hash"):
            self.check()

    def test_base64_extra_record(self):
        path = self.root / "build/base64-source.sha256"
        path.write_bytes(path.read_bytes() * 2)
        self.finalize()
        with self.assertRaisesRegex(ValueError, "Unexpected Base64 source hash"):
            self.check()

    def test_base64_thr_rejects_raw(self):
        (self.root / "build/base64-source.sha256").write_bytes(
            b"7af679347ff40ffc020bb12cbc70900a5acdd573ccd09e83c93deb9b8e8fe4ba  lib/base64.c\n"
        )
        self.finalize()
        with self.assertRaisesRegex(ValueError, "Unexpected Base64 source hash"):
            self.check()

    def test_base64_raw_rejects_thr(self):
        self.result.update(mode="raw", status="RAW_COLLECTED")
        self.finalize()
        with self.assertRaisesRegex(ValueError, "Unexpected Base64 source hash"):
            validate_core(self.root, "cunit", "raw", 0, self.identities)

    def test_base64_raw_gate(self):
        self.result.update(mode="raw", status="RAW_COLLECTED")
        path = self.root / "build/base64-source.sha256"
        path.write_bytes(
            b"7af679347ff40ffc020bb12cbc70900a5acdd573ccd09e83c93deb9b8e8fe4ba  lib/base64.c\n"
        )
        self.finalize()
        self.assertEqual(
            validate_core(self.root, "cunit", "raw", 0, self.identities),
            "RAW_OBSERVATION",
        )
        path.unlink()
        self.finalize()
        with self.assertRaisesRegex(ValueError, "Missing build evidence"):
            validate_core(self.root, "cunit", "raw", 0, self.identities)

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

    def sanitizer_fixture(self, profile):
        self.result.update(profile=profile, exit_code=3, status="FAIL_SANITIZER")
        symbol = "__asan_" if profile == "asan" else "__ubsan_handle_"
        options = (
            "ASAN_OPTIONS=detect_leaks=1:halt_on_error=1"
            if profile == "asan"
            else "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1"
        )
        for name in list(RUNNERS) + ["libfko.so.3.0.0"]:
            path = self.root / "reports" / (name + ".elf.txt")
            path.write_text(path.read_text() + symbol + "\n")
        for name in RUNNERS:
            path = self.root / "tests" / (name + ".log.command")
            path.write_text("env " + options + " bash -c synthetic\n")
        if profile == "asan":
            path = self.root / "build/config.h"
            path.write_text(
                path.read_text() + "#define HAVE_MALLOC 1\n#define HAVE_REALLOC 1\n"
            )
            (self.root / "build/config.log").write_text(
                "ac_cv_func_malloc_0_nonnull=yes\nac_cv_func_realloc_0_nonnull=yes\n"
            )
            (self.root / "build/configure.log.command").write_text(
                "env ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 ./configure --synthetic\n"
            )
        path = self.root / "tests/fko_utests.log"
        path.write_text(
            "ERROR: LeakSanitizer: detected memory leaks\n"
            if profile == "asan"
            else "  Test: aes ...rijndael.c:328:24: runtime error: left shift\n"
        )
        Path(str(path) + ".exit").write_text("1\n")
        Path(str(path) + ".validation").write_text("3\n")
        self.finalize()

    def check_sanitizer(self, profile, rc=3):
        return validate_core(self.root, profile, "thr", rc, self.identities)

    def test_ubsan_finding(self):
        self.sanitizer_fixture("ubsan")
        self.assertEqual(self.check_sanitizer("ubsan"), "FAIL_SANITIZER")

    def test_asan_finding(self):
        self.sanitizer_fixture("asan")
        self.assertEqual(self.check_sanitizer("asan"), "FAIL_SANITIZER")

    def test_finding_cannot_pass(self):
        self.sanitizer_fixture("ubsan")
        self.result.update(exit_code=0, status="COLLECTED")
        self.finalize()
        with self.assertRaises(ValueError):
            self.check_sanitizer("ubsan", 0)

    def test_finding_without_evidence(self):
        self.sanitizer_fixture("ubsan")
        (self.root / "tests/fko_utests.log").write_text("unrelated failure\n")
        self.finalize()
        with self.assertRaises(ValueError):
            self.check_sanitizer("ubsan")

    def test_finding_with_invalid_other_runner(self):
        self.sanitizer_fixture("ubsan")
        (self.root / "tests/fwknopd_utests.log").write_text("")
        self.finalize()
        with self.assertRaises(ValueError):
            self.check_sanitizer("ubsan")

    def test_finding_validation_mismatch(self):
        self.sanitizer_fixture("ubsan")
        (self.root / "tests/fko_utests.log.validation").write_text("1\n")
        self.finalize()
        with self.assertRaises(ValueError):
            self.check_sanitizer("ubsan")

    def test_asan_configure_scope(self):
        self.sanitizer_fixture("asan")
        (self.root / "build/configure.log.command").write_text(
            "./configure --synthetic\n"
        )
        self.finalize()
        with self.assertRaises(ValueError):
            self.check_sanitizer("asan")

    def test_asan_probe_failure(self):
        self.sanitizer_fixture("asan")
        (self.root / "build/config.log").write_text("ac_cv_func_realloc_0_nonnull=no\n")
        self.finalize()
        with self.assertRaises(ValueError):
            self.check_sanitizer("asan")

    def test_asan_leak_checks_required(self):
        self.sanitizer_fixture("asan")
        (self.root / "tests/fko_utests.log.command").write_text(
            "env ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 bash -c synthetic\n"
        )
        self.finalize()
        with self.assertRaises(ValueError):
            self.check_sanitizer("asan")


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

    def put(self, name, rc, text="", command=None):
        (self.root / (name + ".log")).write_text(text)
        (self.root / (name + ".exit")).write_text(str(rc) + "\n")
        if command is None:
            command = ["synthetic command"]
        (self.root / (name + ".command.json")).write_text(json.dumps(command) + "\n")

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

    def asan_fixture(self):
        self.put("sanitizer-control-build", 0)
        self.put("sanitizer-clean", 0)
        self.put(
            "sanitizer-overflow", 87, "ERROR: AddressSanitizer: heap-buffer-overflow"
        )
        self.put("sanitizer-free", 0, command=["./sanitizer-control", "free"])
        text = (
            "==84==ERROR: LeakSanitizer: detected memory leaks\n\n"
            "Direct leak of 32 byte(s) in 1 object(s) allocated from:\n"
            "    #0 __interceptor_malloc\n"
            "    #1 exercise\n\n"
            "SUMMARY: AddressSanitizer: 32 byte(s) leaked in 1 allocation(s).\n"
        )
        self.put("sanitizer-leak", 87, text, ["./sanitizer-control", "leak"])
        return text

    def test_asan(self):
        self.asan_fixture()
        self.assertEqual(self.check("asan"), "CONTROLS_PASS")

    def test_asan_invalid_leak(self):
        text = self.asan_fixture()
        command = ["./sanitizer-control", "leak"]
        for rc, log, args in (
            (0, "", command),
            (0, text, command),
            (86, text, command),
            (124, text, command),
            (139, text, command),
            (87, "unrelated error", command),
            (87, "==84==ERROR: LeakSanitizer: detected memory leaks\n", command),
            (87, text.replace("32 byte", "64 byte"), command),
            (87, text.replace("1 object", "2 object"), command),
            (87, text.replace("1 allocation", "2 allocation"), command),
            (87, text.split("SUMMARY:")[0], command),
            (87, text + text, command),
            (87, text + "Indirect leak of 8 byte(s)\n", command),
            (87, text + "AddressSanitizer:DEADLYSIGNAL\n", command),
            (87, text + "LeakSanitizer has encountered a fatal error\n", command),
            (87, text + "runtime error: overflow\n", command),
            (87, text + "ERROR: AddressSanitizer: heap-buffer-overflow\n", command),
            (87, text, ["./sanitizer-control", "free"]),
        ):
            with self.subTest(rc=rc, log=log, args=args):
                self.put("sanitizer-leak", rc, log, args)
                with self.assertRaises(ValueError):
                    self.check("asan")

    def test_asan_invalid_free(self):
        text = self.asan_fixture()
        command = ["./sanitizer-control", "free"]
        for rc, log, args in (
            (87, "", command),
            (0, text, command),
            (0, "unexpected output\n", command),
            (124, "", command),
            (0, "", ["./sanitizer-control", "clean"]),
        ):
            with self.subTest(rc=rc, log=log, args=args):
                self.put("sanitizer-free", rc, log, args)
                with self.assertRaises(ValueError):
                    self.check("asan")

    def test_asan_missing_allocation_evidence(self):
        for mode in ("free", "leak"):
            for suffix in ("log", "exit", "command.json"):
                self.asan_fixture()
                path = self.root / ("sanitizer-" + mode + "." + suffix)
                path.unlink()
                with self.subTest(path=path.name), self.assertRaises(OSError):
                    self.check("asan")

    def test_ubsan(self):
        self.put("sanitizer-control-build", 0)
        self.put("sanitizer-clean", 0)
        self.put("sanitizer-overflow", 1, "runtime error: signed integer overflow")
        self.assertEqual(self.check("ubsan"), "CONTROLS_PASS")

    def test_sanitizer_cli_with_controls(self):
        fixture = CoreTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.sanitizer_fixture("ubsan")
        self.core_sha = digest(fixture.root / "SHA256SUMS")
        self.put("sanitizer-control-build", 0)
        self.put("sanitizer-clean", 0)
        self.put("sanitizer-overflow", 1, "runtime error: signed integer overflow")
        self.finalize("ubsan")
        args = [
            sys.executable,
            "-B",
            str(Path(__file__).with_name("validate.py")),
            str(fixture.root),
            "ubsan",
            "thr",
            "3",
            *fixture.identities.values(),
            "--controls",
            str(self.root),
            "--controls-exit",
            "0",
        ]
        with subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        ) as process:
            stdout, stderr = process.communicate()
            self.assertEqual(process.returncode, 3, stderr)
        self.assertEqual(
            stdout.decode().splitlines(), ["CONTROLS_PASS", "FAIL_SANITIZER"]
        )
        # A broken control must not turn a product finding into a successful gate.
        self.put("sanitizer-overflow", 0)
        self.finalize("ubsan")
        with subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        ) as process:
            stdout, _ = process.communicate()
            self.assertEqual(process.returncode, 2)
        self.assertNotIn(b"CONTROLS_PASS", stdout)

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
