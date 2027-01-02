#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic qualification-report controls; no product execution."""

import importlib.util
import pathlib
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location(
    "fwknop_test_summary", str(pathlib.Path(__file__).with_name("test-summary.py")))
S = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(S)


def frame(profile):
    return ["FWKNOP-SUMMARY BEGIN " + profile] + [
        "PASS " + marker for marker in S.PROFILES[profile]
    ] + ["FWKNOP-SUMMARY END " + profile]


def complete_log():
    lines = []
    for profile in S.PROFILES:
        lines.extend(frame(profile))
    return "\n".join(lines + [S.REPLAY_REJECTION, S.COMPLETE]) + "\n"


def restart_transcript(misassigned=False):
    """Use literal RST frame contents observed in the Bionic CI log."""
    cli = ("RST-T01", "RST-T02", "RST-T03", "RST-T04")
    report = ("RST-T05", "RST-T06", "RST-T09", "RST-T10", "RST-T11",
              "RST-T12", "RST-T13", "RST-T14", "RST-T15")
    if misassigned:
        cli += report[:2]
        report = report[2:]

    lines = []
    for profile in S.PROFILES:
        variant = profile.split("/", 1)[1]
        if variant in ("restart-cli", "restart-report"):
            markers = cli if variant == "restart-cli" else report
            lines.append("FWKNOP-SUMMARY BEGIN " + profile)
            lines.extend("PASS " + marker for marker in markers)
            lines.append("FWKNOP-SUMMARY END " + profile)
        else:
            lines.extend(frame(profile))
    return "\n".join(lines + [S.REPLAY_REJECTION, S.COMPLETE]) + "\n"


class SummaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.out = self.root / "packages"
        self.out.mkdir()
        (self.root / "runner").mkdir()
        for key, _, status in S.LEGACY:
            self.put(key + ".status", status + "\n")
        self.put("lintian-summary.txt", "\n".join(S.LINTIAN_LINES) + "\n")
        for filename, tests, asserts in (
            ("fko_utests.log", 28, 178),
            ("fwknop_utests.log", 2, 12),
            ("fwknopd_utests.log", 1, 6),
        ):
            self.put(filename, " tests {0} {0} {0} 0 0\n asserts {1} {1} {1} 0 n/a\n".format(
                tests, asserts))
        self.put("gpg-prefix-contract.log", "\n".join(
            ["PASS GPG legacy: Success", "PASS Rijndael: Success"] +
            ["PASS GPG short " + c + ": Success" for c in "ABCDEFGHIJKLMNOP"] +
            ["PASS 88 checks; profile=candidate"]) + "\n")
        self.put("test-summary-selftest.status", "PASS\n")
        self.put("summary-selftest.log", "Ran 37 tests in 0.1s\n\nOK\n")
        self.put("replay-lifecycle.log", complete_log())
        self.put("BUILD_EXIT_CODE", "0\n")

    def put(self, name, text):
        (self.out / name).write_bytes(text.encode("utf-8"))

    def report(self, full=True, build=0):
        return S.container_report(self.out, build, full)

    def publish(self):
        result, files = self.report()
        S.write_files(self.out, files)
        return result

    def transition(self, state="PASS"):
        runner = self.root / "runner"
        (runner / "transition.status").write_text(state + "\n", encoding="utf-8")
        (runner / "transition.log").write_text(
            "PASS T22 Bionic5 package transition\n", encoding="utf-8")

    def group(self, groups, name):
        return next(g for g in groups if g["group"] == name)

    def test_SUM_T01_full_results(self):
        result, _ = self.report()
        self.assertEqual(result["qualification_exit_code"], 0)
        self.assertEqual(result["expected_profiles"], 57)

    def test_SUM_T02_unique_identity(self):
        rows, _, errors = S.inventory(complete_log())
        self.assertFalse(errors)
        self.assertEqual(len(rows), len(set(
            (r["group"], r["id"], r["profile"]) for r in rows)))

    def test_SUM_T03_optimization_profiles(self):
        rows, _, _ = S.inventory(complete_log())
        self.assertEqual({r["profile"] for r in rows if r["id"] == "TCP-ST-T01"},
                         {"O0/tcp-child-stop", "O2/tcp-child-stop"})

    def test_SUM_T04_multiple_variants(self):
        _, groups, _ = S.inventory(complete_log())
        cap = self.group(groups, "CAP")
        self.assertEqual((cap["cases"], cap["executions_expected"]), (23, 88))

    def test_SUM_T05_missing_case(self):
        _, groups, errors = S.inventory(complete_log().replace("PASS TCP-ST-T01\n", "", 1))
        self.assertTrue(errors)
        self.assertEqual(self.group(groups, "TCP-ST")["status"], "INCOMPLETE")

    def test_SUM_T06_missing_profile(self):
        log = complete_log().replace("\n".join(frame("O2/tcp-child-stop")) + "\n", "")
        self.assertTrue(S.inventory(log)[2])

    def test_SUM_T07_duplicate_case(self):
        log = complete_log().replace("PASS TCP-ST-T01\n", "PASS TCP-ST-T01\n"*2, 1)
        self.assertTrue(S.inventory(log)[2])

    def test_SUM_T08_unknown_case(self):
        log = complete_log().replace("PASS TCP-ST-T01", "PASS TCP-ST-T99", 1)
        self.assertTrue(S.inventory(log)[2])

    def test_SUM_T09_unknown_group(self):
        log = complete_log().replace("PASS TCP-ST-T01", "PASS UNKNOWN-T01", 1)
        self.assertTrue(S.inventory(log)[2])

    def test_SUM_T10_unknown_profile(self):
        log = complete_log().replace("O0/tcp-child-stop", "O0/unknown")
        self.assertTrue(S.inventory(log)[2])

    def test_SUM_T11_invalid_record(self):
        log = complete_log().replace("FWKNOP-SUMMARY BEGIN O0/", "FWKNOP-SUMMARY BAD O0/", 1)
        self.assertTrue(S.inventory(log)[2])

    def test_SUM_T12_conflict_or_unfinished(self):
        log = complete_log().replace("PASS TCP-ST-T01\n", "PASS TCP-ST-T01\nFAIL TCP-ST-T01\n", 1)
        _, groups, errors = S.inventory(log)
        self.assertTrue(errors)
        self.assertEqual(self.group(groups, "TCP-ST")["status"], "FAIL")
        self.assertTrue(S.inventory(complete_log().replace("FWKNOP-SUMMARY END O1/reload\n", ""))[2])
        self.assertTrue(S.inventory(S.COMPLETE + "\n" + complete_log().replace(S.COMPLETE, ""))[2])

    def test_SUM_T13_composite_support(self):
        _, groups, errors = S.inventory(complete_log())
        self.assertFalse(errors)
        cfg = self.group(groups, "NFQ-CFG")
        self.assertEqual((cfg["cases"], cfg["executions_expected"], cfg["support_expected"]),
                         (24, 48, 8))
        log = complete_log().replace("PASS NFQ-CFG-RELOAD-DELAY\n", "", 1)
        self.assertTrue(S.inventory(log)[2])

    def test_SUM_T14_named_offline(self):
        _, groups, errors = S.inventory(complete_log())
        self.assertFalse(errors)
        off = self.group(groups, "OFFLINE")
        self.assertEqual((off["cases"], off["executions_expected"]), (17, 40))

    def test_SUM_T15_metrics(self):
        rows, groups, errors = S.inventory(complete_log())
        self.assertFalse(errors)
        self.assertEqual(sum(g["cases"] for g in groups), 509)
        self.assertEqual(sum(g["executions_expected"] for g in groups), 1065)
        self.assertEqual(sum(g["support_expected"] for g in groups), 14)
        self.assertEqual(len(rows), 1079)

    def test_SUM_T16_duplicate_general_log(self):
        before = self.report()
        self.put("build.log", complete_log() * 2)
        self.assertEqual(self.report(), before)

    def test_SUM_T17_plain_status(self):
        self.put("packages.status", "PASS extra\n")
        self.assertEqual(S.status_value(self.out, "packages", "PASS"), "INCOMPLETE")
        self.assertEqual(self.report()[0]["qualification_exit_code"], 1)

    def test_SUM_T18_count_status(self):
        self.put("models-c99.status", "PASS (1/16 model binaries)\n")
        self.assertEqual(self.report()[0]["qualification_exit_code"], 1)

    def test_SUM_T19_fail_status(self):
        self.put("product.status", "FAIL\n")
        self.assertIn("product", self.report()[0]["blockers"])

    def test_SUM_T20_incomplete_status(self):
        self.put("product.status", "INCOMPLETE\n")
        self.assertEqual(self.report()[0]["qualification_exit_code"], 1)

    def test_SUM_T21_required_not_run(self):
        (self.out / "product.status").unlink()
        self.assertEqual(self.report()[0]["qualification_exit_code"], 1)

    def test_SUM_T22_optional_not_run(self):
        result, files = self.report()
        self.assertIn("NOT RUN (separate from CUnit)", files["test-summary.txt"])
        self.assertEqual(result["qualification_exit_code"], 0)

    def test_SUM_T23_lintian_overrides(self):
        self.assertEqual(self.report()[0]["qualification_exit_code"], 0)
        self.put("lintian-summary.txt", "Lintian totals E:0 W:0 I:0 O:0\n")
        self.assertIn("lintian evidence", self.report()[0]["blockers"])

    def test_SUM_T24_unknown_lintian(self):
        self.put("lintian.status", "PASS WITH UNAPPROVED OVERRIDES\n")
        self.assertEqual(self.report()[0]["qualification_exit_code"], 1)

    def test_SUM_T25_legacy_labels(self):
        result, files = self.report()
        self.assertEqual(len(result["legacy"]), 22)
        lines = files["test-summary.txt"].splitlines()
        for _, label, status in S.LEGACY:
            self.assertEqual(lines.count(S.line(label, status)), 1)

    def test_SUM_T26_package_only(self):
        result, _ = self.report(full=False)
        self.assertEqual(result["build_exit_code"], 0)
        self.assertEqual(result["qualification_exit_code"], 1)

    def test_SUM_T27_build_failure(self):
        result, files = self.report(build=9)
        self.assertEqual(result["build_exit_code"], 9)
        self.assertIn("=== CI CHECKS: NOT READY ===", files["test-summary.txt"])

    def test_SUM_T28_container_before_transition(self):
        self.publish()
        self.assertTrue(S.verify_container(self.out))
        ready, text = S.runner_report(self.root, "before-upload", "success", "pending")
        self.assertFalse(ready)
        self.assertIn("T22 Bionic5 transition       NOT RUN", text)

    def test_SUM_T29_transition(self):
        self.publish()
        self.transition("FAIL")
        self.assertFalse(S.runner_report(self.root, "after-upload", "success", "success")[0])
        self.transition()
        self.assertTrue(S.runner_report(self.root, "after-upload", "success", "success")[0])

    def test_SUM_T30_pre_upload(self):
        self.publish()
        self.transition()
        valid, text = S.runner_report(self.root, "before-upload", "success", "pending")
        self.assertTrue(valid)
        self.assertIn("=== CI CHECKS: PENDING (artifact upload pending) ===", text)
        self.assertNotIn("=== CI CHECKS: READY ===", text)
        self.assertFalse(S.runner_report(self.root, "after-upload", "success", "failure")[0])

    def test_SUM_T31_artifact_consistency(self):
        self.publish()
        self.assertTrue(S.verify_container(self.out))
        with (self.out / "regression-results.tsv").open("a", encoding="utf-8") as stream:
            stream.write("unexpected\n")
        self.assertFalse(S.verify_container(self.out))

    def test_SUM_T32_deterministic(self):
        self.assertEqual(self.report(), self.report())


    def test_SUM_T33_observed_restart_profiles(self):
        self.put("replay-lifecycle.log", restart_transcript())
        result, _ = self.report()
        rst = self.group(result["groups"], "RST")
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["qualification_exit_code"], 0)
        self.assertEqual((rst["cases"], rst["executions_expected"],
                          rst["executions_passed"], rst["status"]),
                         (13, 26, 26, "PASS"))

    def test_SUM_T34_reject_misassigned_restart_profiles(self):
        self.put("replay-lifecycle.log", restart_transcript(misassigned=True))
        result, _ = self.report()
        rst = self.group(result["groups"], "RST")
        self.assertTrue(result["errors"])
        self.assertEqual(result["qualification_exit_code"], 1)
        self.assertEqual(rst["status"], "INCOMPLETE")
        self.assertEqual(rst["executions_passed"], 0)


    def test_SUM_T35_reject_old_cunit_count(self):
        self.put("fko_utests.log", " tests 27 27 27 0 0\n asserts 157 157 157 0 n/a\n")
        result, _ = self.report()
        self.assertIn("CUnit evidence", result["blockers"])
        self.assertEqual(result["qualification_exit_code"], 1)

    def test_SUM_T36_require_gpg_evidence(self):
        (self.out / "gpg-prefix-contract.log").unlink()
        result, _ = self.report()
        self.assertIn("GPG-395 evidence", result["blockers"])
        self.assertEqual(result["qualification_exit_code"], 1)

    def test_SUM_T37_reject_partial_or_failed_gpg_evidence(self):
        self.put("gpg-prefix-contract.log", "PASS 88 checks; profile=candidate\n")
        self.assertIn("GPG-395 evidence", self.report()[0]["blockers"])
        self.put("gpg-prefix-contract.status", "FAIL\n")
        self.assertIn("gpg-prefix-contract", self.report()[0]["blockers"])
        self.assertEqual(self.report()[0]["qualification_exit_code"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
