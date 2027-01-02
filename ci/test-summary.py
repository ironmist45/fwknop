#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Validate and render Bionic qualification evidence (Python 3.6+)."""

import argparse
import collections
import json
import pathlib
import re
import sys

LEGACY = (
    ("packages", "Packages and versions", "PASS"),
    ("info", "Texinfo freshness", "PASS"),
    ("policy", "Package policy and ELF", "PASS"),
    ("cache-cli", "Bionic5 cache CLI", "PASS"),
    ("replay-lifecycle", "B5-03.5 replay lifecycle", "PASS"),
    ("dc2", "B5-04 DC2 format/policy/GC", "PASS (38688 oracle cases)"),
    ("safeguards", "B5-05.2 runtime safeguards", "PASS"),
    ("diagnostics", "B5-05.3 DC2 diagnostics", "PASS"),
    ("remediation", "B5-05.4 F01-F04", "PASS"),
    ("sigchld", "B4-BE-001 SIGCHLD", "PASS"),
    ("models-c99", "Model suite (c99)", "PASS (16/16 model binaries)"),
    ("mutants-c99", "Synthetic mutants (c99)", "PASS (35/35 expected SIGABRT)"),
    ("models-c11", "Model suite (c11)", "PASS (16/16 model binaries)"),
    ("mutants-c11", "Synthetic mutants (c11)", "PASS (35/35 expected SIGABRT)"),
    ("product", "Product tests", "PASS"),
    ("sanitized", "ASan and UBSan", "PASS"),
    ("expiry-build", "Expiry (compile only)", "PASS"),
    ("server-check", "Server Automake", "PASS (3/3 Automake)"),
    ("cunit", "CUnit (separate)", "PASS (31/31 tests)"),
    ("gpg-prefix-contract", "GPG-395 prefix/HMAC", "PASS (88 checks)"),
    ("wextra", "Compiler warning audit", "PASS"),
    ("lintian", "Lintian", "PASS WITH OVERRIDES"),
)

GROUPS = (
    ("TCP-ST", "TCP child shutdown"),
    ("PID-FD", "PID file descriptor lifecycle"),
    ("CLI-MODE", "Server CLI mode validation"),
    ("TCP-ISO", "TCP child isolation"),
    ("RST", "Daemon restart handling"),
    ("CAP", "Capture backend lifecycle"),
    ("RDY", "Daemon startup readiness"),
    ("UDP", "UDP capture validation"),
    ("UDP-FD", "UDP descriptor and timeout handling"),
    ("NFQ", "Netfilter queue capture"),
    ("NFQ-CB", "Netfilter queue callback handling"),
    ("NFQ-CFG", "Netfilter queue configuration"),
    ("MAINT", "Periodic capture maintenance"),
    ("PCAP", "Packet capture lifecycle"),
    ("OFFLINE", "Offline PCAP diagnostics"),
    ("PCAP-INIT", "Packet capture initialization"),
    ("KEY-OUT", "Key output handling"),
    ("KEY-CLI", "Client key output"),
    ("KEY-DST", "Key output destinations"),
    ("KEY-PERM", "Key file permissions"),
    ("RC-SAVE", "Client configuration persistence"),
)

DISPLAY = {
    "replay-lifecycle": "Replay cache lifecycle",
    "dc2": "DC2 cache format, policy and garbage collection",
    "safeguards": "DC2 runtime safeguards",
    "diagnostics": "DC2 diagnostics",
    "remediation": "DC2 remediation regressions",
    "sigchld": "Child process signal handling (SIGCHLD)",
}

# Explicit reviewed source contracts, not maxima inferred from log output.
# Each profile includes only cases emitted by its selected launcher.
def ids(prefix, *numbers):
    return tuple(prefix + "{:02d}".format(n) for n in numbers)


def span(prefix, first, last):
    return ids(prefix, *range(first, last + 1))


CAP_COMMON = ids("CAP-T", 1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13,
                 14, 17, 18, 19, 20, 21, 22, 23, 25) + (
    "OFFLINE-TCP-ISOLATION", "OFFLINE-HUP-TERMINATES",
)
OFFLINE_SUPPORTED = (
    "OFFLINE-CLASSIFY-FILE", "OFFLINE-LIVE-POLICY", "OFFLINE-SOURCE-REJECT",
    "OFFLINE-PROFILE-REJECT", "OFFLINE-RELOAD-REJECT",
    "OFFLINE-TERMINAL-UNCHANGED",
)
CAP_UDP = (
    "CAP-T15 (UDP resource ownership with mocked setup)",
    "CAP-T16 (UDP cleanup single attempt)",
)
SUPPORT = frozenset((
    "MAINT-PARITY-PCAP", "MAINT-PARITY-UDP", "MAINT-PARITY-NFQ",
    "NFQ-CFG-NORMALIZE-EQUIVALENT", "NFQ-CFG-RELOAD-EQUIVALENT",
    "NFQ-CFG-RELOAD-DELAY", "NFQ-CFG-DISABLED-BUILD",
))

# The variants follow test/check-replay-lifecycle.sh and its C emitters.
VARIANTS = (
    ("offline-supported", OFFLINE_SUPPORTED),
    ("offline-dbm", ("OFFLINE-UNSUPPORTED-BUILD",)),
    ("offline-no-cache", ("OFFLINE-UNSUPPORTED-BUILD",)),
    ("offline-command", ("OFFLINE-COMMAND-ISOLATION",)),
    ("offline-cache", (
        "OFFLINE-CACHE-NO-CREATE", "OFFLINE-CACHE-READONLY",
        "OFFLINE-CACHE-REJECT-MUTATION", "OFFLINE-CACHE-NO-SIDECAR",
    )),
    ("maintenance-contract", span("MAINT-T", 1, 12)),
    ("tcp-child-stop", span("TCP-ST-T", 1, 24)),
    ("tcp-child-isolation",
     span("TCP-ISO-T", 1, 22) + span("TCP-ISO-T", 25, 28)),
    ("pid-fd-contract", span("PID-FD-LOCAL-", 1, 24)),
    ("cli-mode-contract",
     span("CLI-MODE-LOCAL-", 1, 24) + span("PCAP-INIT-T", 1, 8)),
    # restart-contract.c emits T01-T04 in the CLI build and T05-T06,
    # T09-T15 in the report build. Preserve the actual profile boundary.
    ("restart-cli", span("RST-T", 1, 4)),
    ("restart-report", span("RST-T", 5, 6) + span("RST-T", 9, 15)),
    ("capture-contract", CAP_COMMON),
    ("capture-udp-contract", CAP_UDP),
    ("udp-receive-contract",
     span("UDP-T", 1, 24) + span("UDP-FD-T", 1, 22) +
     span("MAINT-T", 17, 20) + ("MAINT-PARITY-UDP",)),
    ("nfq-event-contract",
     span("NFQ-T", 1, 28) + span("NFQ-CB-T", 1, 25) +
     span("NFQ-CFG-T", 16, 18) + span("MAINT-T", 21, 24) +
     ("MAINT-PARITY-NFQ",)),
    ("nfq-config-contract",
     span("NFQ-CFG-T", 1, 15) + ids("NFQ-CFG-T", 22, 23) +
     ("NFQ-CFG-NORMALIZE-EQUIVALENT",)),
    ("capture-nfq-contract",
     CAP_COMMON + ids("NFQ-CFG-T", 19, 21) +
     ("NFQ-CFG-RELOAD-EQUIVALENT", "NFQ-CFG-RELOAD-DELAY")),
    ("nfq-config-disabled", ("NFQ-CFG-DISABLED-BUILD",)),
    ("nfq-composite", ids("NFQ-CFG-T", 20, 24)),
    ("pcap-termination-contract",
     span("PCAP-T", 1, 26) + span("PCAP-INIT-T", 9, 24) +
     ids("MAINT-T", 13, 14, 15, 16, 25, 26) +
     ("MAINT-PARITY-PCAP", "OFFLINE-PCAP-ISOLATION",
      "OFFLINE-PCAP-NO-FALLBACK", "OFFLINE-PCAP-TERMINATION")),
    ("maintenance-composite", ids("MAINT-T", 28)),
    ("pcap-native-eof", ids("PCAP-T", 27, 28)),
    ("readiness-contract", span("RDY-LOCAL-", 1, 36)),
    ("key-output-contract", span("KEY-OUT-T", 1, 24)),
    ("client-key-output-contract", span("KEY-CLI-T", 1, 24)),
    ("client-rc-save-contract", span("RC-SAVE-T", 1, 28) + ids("RC-SAVE-T", 30)),
    ("key-destination-contract",
     span("KEY-DST-T", 1, 24) + span("KEY-PERM-T", 1, 18)),
)

PROFILES = collections.OrderedDict(
    (opt + "/" + variant, markers)
    for opt in ("O0", "O2") for variant, markers in VARIANTS
)
PROFILES["O1/reload"] = ("MAINT-T27",)
FRAME = "FWKNOP-SUMMARY "
COMPLETE = "PASS B5-03.5 packaged CLI and replay lifecycle"
REPLAY_REJECTION = "[EXPECTED] Incomplete or invalid digest file entry at line 2"
NOT_READY = "=== RELEASE READINESS: NOT READY (final artifact verification pending) ==="

LINTIAN_LINES = (
    "Lintian packages checked     5/5",
    "Lintian totals               E:0 W:0 I:0 O:2",
    "O: fwknop-server: non-standard-file-perm etc/fwknop/access.conf 0600 != 0644",
    "O: fwknop-server: non-standard-file-perm etc/fwknop/fwknopd.conf 0600 != 0644",
)


def read(path):
    try:
        return path.read_bytes().decode("utf-8")
    except FileNotFoundError:
        return None


def group_id(marker):
    # Longest group name first: e.g. NFQ-CFG is not NFQ.
    for group, _ in sorted(GROUPS, key=lambda row: -len(row[0])):
        if marker.startswith(group + "-"):
            return group
    raise ValueError("unregistered marker " + marker)


def test_id(marker):
    return marker.split(" ", 1)[0]


def validate_registry():
    for profile, markers in PROFILES.items():
        if len(set(map(test_id, markers))) != len(markers):
            raise ValueError("duplicate expected ID in " + profile)
        for marker in markers:
            group_id(marker)


def inventory(log):
    """Return evidence limited to explicit, successfully closed frames."""
    validate_registry()
    seen = collections.Counter()
    started, ended, bad, failed = set(), set(), set(), set()
    errors = []
    active = None
    completions = 0
    rejections = 0

    def error(message, profile=None):
        errors.append(message)
        if profile in PROFILES:
            bad.add(profile)

    for number, line in enumerate((log or "").splitlines(), 1):
        if line.startswith(FRAME):
            match = re.fullmatch(r"FWKNOP-SUMMARY (BEGIN|END) ([A-Za-z0-9/-]+)", line)
            if not match:
                error("invalid frame at line {}".format(number), active)
                continue
            action, profile = match.groups()
            if profile not in PROFILES:
                error("unknown profile " + profile, active)
                continue
            if action == "BEGIN":
                if active is not None:
                    error("nested frame " + profile, active)
                    bad.add(profile)
                if profile in started:
                    error("repeated profile " + profile, profile)
                started.add(profile)
                active = profile
            elif active != profile:
                error("unmatched end " + profile, profile)
                if active is not None:
                    bad.add(active)
            else:
                ended.add(profile)
                active = None
            continue
        if line == COMPLETE:
            completions += 1
            if active is not None or len(ended) != len(PROFILES):
                error("completion before all profiles closed", active)
            continue
        if line == REPLAY_REJECTION:
            rejections += 1
            continue
        if line.startswith("PASS "):
            marker = line[5:]
            if active is None:
                error("unframed result at line {}".format(number))
            elif marker not in PROFILES[active]:
                error("unexpected result in {} at line {}".format(active, number), active)
            else:
                seen[(active, marker)] += 1
                if seen[(active, marker)] != 1:
                    error("duplicate result {} / {}".format(active, test_id(marker)), active)
        elif active is not None and (line.startswith("FAIL ") or line.startswith("[FAIL]")):
            failed.add(active)
            error("failure marker in {} at line {}".format(active, number), active)

    if active is not None:
        error("unterminated profile " + active, active)
    if completions != 1:
        error("expected exactly one lifecycle completion")
    if rejections != 1:
        error("expected exactly one lifecycle rejection marker")

    rows = []
    for profile, markers in PROFILES.items():
        if profile not in ended:
            error("missing completed profile " + profile, profile)
        missing = [m for m in markers if seen[(profile, m)] != 1]
        if missing:
            error("missing or nonunique results in " + profile, profile)
        for marker in markers:
            count = seen[(profile, marker)]
            state = ("PASS" if profile in ended and profile not in bad and count == 1
                     else "FAIL" if profile in failed
                     else "NOT RUN" if log is None
                     else "INCOMPLETE")
            rows.append({
                "group": group_id(marker), "id": test_id(marker),
                "profile": profile, "kind": "support" if marker in SUPPORT else "case",
                "observed": count, "status": state,
            })

    groups = []
    for group, name in GROUPS:
        members = [r for r in rows if r["group"] == group]
        cases = [r for r in members if r["kind"] == "case"]
        support = [r for r in members if r["kind"] == "support"]
        groups.append({
            "group": group, "name": name,
            "cases": len(set(r["id"] for r in cases)),
            "executions_expected": len(cases),
            "executions_passed": sum(r["status"] == "PASS" for r in cases),
            "support_expected": len(support),
            "support_passed": sum(r["status"] == "PASS" for r in support),
            "status": ("PASS" if all(r["status"] == "PASS" for r in members)
                       else "FAIL" if any(r["status"] == "FAIL" for r in members)
                       else "NOT RUN" if log is None else "INCOMPLETE"),
        })
    return rows, groups, errors


def status_value(out, key, expected):
    value = read(out / (key + ".status"))
    if value is None:
        return "NOT RUN"
    if value == expected + "\n":
        return expected
    for other in ("FAIL", "NOT RUN", "INCOMPLETE"):
        if value == other + "\n":
            return other
    if key == "lintian" and value == "WARN\n":
        return "WARN"
    return "INCOMPLETE"


def cunit_assertions(out):
    total_tests = total_asserts = 0
    for filename in ("fko_utests.log", "fwknop_utests.log", "fwknopd_utests.log"):
        text = read(out / filename)
        if text is None:
            return None
        for kind in ("tests", "asserts"):
            matches = re.findall(
                r"^\s*" + kind + r"\s+(\d+)\s+(\d+)\s+(\d+)\s+0\s+(?:0|n/a)\s*$",
                text, re.M,
            )
            if len(matches) != 1:
                return None
            a, b, c = map(int, matches[0])
            if not (a == b == c and a > 0):
                return None
            if kind == "tests":
                total_tests += a
            else:
                total_asserts += a
    return total_asserts if total_tests == 31 else None


def line(label, value):
    return "{:<28} {}".format(label, value)


def container_report(out, build_status, full):
    rows, groups, errors = inventory(read(out / "replay-lifecycle.log"))
    legacy = []
    blockers = []
    for key, label, expected in LEGACY:
        value = status_value(out, key, expected)
        if value != expected:
            blockers.append(key)
        legacy.append({"key": key, "label": label,
                       "name": DISPLAY.get(key, label), "status": value})
    lintian = read(out / "lintian-summary.txt")
    lintian_ok = lintian is not None and tuple(lintian.splitlines()) == LINTIAN_LINES
    if not lintian_ok:
        blockers.append("lintian evidence")
    assertions = cunit_assertions(out)
    if assertions is None:
        blockers.append("CUnit evidence")

    # Require the complete deterministic transcript, not merely a PASS status.
    gpg_log = read(out / "gpg-prefix-contract.log")
    gpg_expected = (
        "PASS GPG legacy: Success", "PASS Rijndael: Success",
    ) + tuple("PASS GPG short " + c + ": Success" for c in "ABCDEFGHIJKLMNOP") + (
        "PASS 88 checks; profile=candidate",
    )
    if gpg_log is None or tuple(gpg_log.splitlines()) != gpg_expected:
        blockers.append("GPG-395 evidence")

    selftest = status_value(out, "test-summary-selftest", "PASS")
    selftest_log = read(out / "summary-selftest.log") or ""
    if selftest == "PASS" and not (
        re.search(r"^Ran 37 tests in ", selftest_log, re.M) and
        "OK" in selftest_log.splitlines()
    ):
        selftest = "INCOMPLETE"
    if selftest != "PASS":
        blockers.append("summary self-tests")
    if errors:
        blockers.append("regression evidence")
    if build_status:
        blockers.append("build failed")
    if not full:
        blockers.append("full qualification not requested")
    ready = not blockers
    result = {
        "schema_version": 1,
        "mode": "full" if full else "package-only",
        "build_exit_code": build_status,
        "qualification_exit_code": 0 if ready else 1,
        "expected_profiles": len(PROFILES),
        "groups": groups, "legacy": legacy,
        "cunit_assertions": assertions,
        "summary_selftest": selftest,
        "errors": errors, "blockers": blockers,
    }
    output = ["", "=== TEST SUMMARY ==="]
    output.extend(line(r["label"], r["status"]) for r in legacy)
    if lintian is not None:
        output.extend(lintian.splitlines())
    output.extend((
        line("Autopkgtest", "NOT RUN (separate from CUnit)"),
        line("CUnit assertions", str(assertions) if assertions is not None else "INCOMPLETE"),
        "",
        "--- SERVER REGRESSION SUITES ---",
    ))
    for group in groups:
        if group["group"] == "KEY-OUT":
            output.extend(("", "--- KEY AND CLIENT REGRESSION SUITES ---"))
        value = "{} ({} cases; {}/{} executions)".format(
            group["status"], group["cases"], group["executions_passed"],
            group["executions_expected"])
        output.append("{:<38} {}".format(group["name"], value))
    output.extend((
        "", line("Report validation self-tests", selftest),
        line("Build exit code", build_status),
        line("Qualification exit code", result["qualification_exit_code"]),
    ))
    if blockers:
        output.append("Qualification blockers: " + ", ".join(blockers))
    output.extend(("=== CI CHECKS: {} ===".format("READY" if ready else "NOT READY"),
                   NOT_READY))
    table = ["group\ttest_id\tprofile\tkind\tobserved\tstatus"]
    table.extend("\t".join(str(row[k]) for k in (
        "group", "id", "profile", "kind", "observed", "status"
    )) for row in rows)
    files = {
        "regression-results.tsv": "\n".join(table) + "\n",
        "regression-summary.json": json.dumps(result, indent=2, sort_keys=True) + "\n",
        "test-summary.txt": "\n".join(output) + "\n",
        "QUALIFICATION_EXIT_CODE": str(result["qualification_exit_code"]) + "\n",
    }
    return result, files


def write_files(out, files):
    for name in sorted(files):
        target = out / name
        temporary = out / ("." + name + ".tmp")
        temporary.write_bytes(files[name].encode("utf-8"))
        temporary.replace(target)


def verify_container(out):
    raw = read(out / "BUILD_EXIT_CODE")
    if raw != "0\n":
        return False
    result, files = container_report(out, 0, True)
    return (result["qualification_exit_code"] == 0 and
            all(read(out / name) == data for name, data in files.items()))


def runner_report(root, phase, workflow, upload):
    packages = root / "packages"
    runner = root / "runner"
    try:
        container_ok = verify_container(packages)
    except (OSError, UnicodeError, ValueError):
        container_ok = False
    transition = status_value(runner, "transition", "PASS")
    if transition == "PASS":
        transition_log = read(runner / "transition.log") or ""
        if transition_log.splitlines().count("PASS T22 Bionic5 package transition") != 1:
            transition = "INCOMPLETE"
    report = read(packages / "test-summary.txt")
    diff = read(runner / "build-diff.txt")
    before_upload = phase == "before-upload"
    ok = container_ok and transition == "PASS" and workflow == "success"
    ready = ok and not before_upload and upload == "success"
    text = [diff.rstrip() if diff else "Previous build comparison unavailable",
            "", "Workflow before {}: {}".format(
                "artifact upload" if before_upload else "summary", workflow)]
    if report:
        text.extend(l for l in report.splitlines()
                    if not l.startswith(("=== CI CHECKS:", "=== RELEASE READINESS:")))
    else:
        text.extend(("=== TEST SUMMARY ===", "Container report unavailable"))
    text.extend((
        "", "--- BIONIC TRANSITION QUALIFICATION ---",
        line("Container qualification", "PASS" if container_ok else "INCOMPLETE"),
        line("T22 Bionic5 transition", transition),
        line("Artifact upload", "PENDING" if before_upload else upload.upper()),
        "=== CI CHECKS: {} ===".format(
            "READY" if ready else "PENDING (artifact upload pending)" if ok and before_upload
            else "NOT READY"),
        NOT_READY,
    ))
    valid = ok if before_upload else ready
    return valid, "\n".join(text) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command")
    container = sub.add_parser("container")
    container.add_argument("--out", type=pathlib.Path, required=True)
    container.add_argument("--build-status", type=int, required=True)
    container.add_argument("--mode", choices=("full", "package-only"), required=True)
    verify = sub.add_parser("verify")
    verify.add_argument("--out", type=pathlib.Path, required=True)
    runner = sub.add_parser("runner")
    runner.add_argument("--root", type=pathlib.Path, required=True)
    runner.add_argument("--phase", choices=("before-upload", "after-upload"), required=True)
    runner.add_argument("--result", required=True)
    runner.add_argument("--upload", default="pending")
    runner.add_argument("--target", type=pathlib.Path, required=True)
    options = parser.parse_args()
    if options.command == "container":
        _, files = container_report(options.out, options.build_status, options.mode == "full")
        write_files(options.out, files)
        return 0
    if options.command == "verify":
        if verify_container(options.out):
            print("[PASS] Structured qualification evidence verified")
            return 0
        print("[FAIL] Structured qualification evidence invalid", file=sys.stderr)
        return 1
    if options.command == "runner":
        valid, report = runner_report(options.root, options.phase, options.result, options.upload)
        options.target.write_bytes(report.encode("utf-8"))
        return 0 if valid or options.result != "success" else 1
    parser.error("command required")
    return 2


if __name__ == "__main__":
    sys.exit(main())
