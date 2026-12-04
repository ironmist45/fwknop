# SPDX-License-Identifier: GPL-2.0-or-later
"""Validate evidence; no release authorization. Python 3.6 compatible."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

PROFILES = ("cunit", "asan", "ubsan", "fiu", "coverage")
RUNNERS = {"fko_utests": (6, 27), "fwknop_utests": (1, 2), "fwknopd_utests": (1, 1)}
KEYS = {
    "rc",
    "init_rc",
    "registration_rc",
    "run_rc",
    "api_rc",
    "cleanup_rc",
    "expected_suites",
    "expected_tests",
    "registered_suites",
    "registered_tests",
    "suites_run",
    "suites_failed",
    "tests_run",
    "tests_failed",
    "asserts",
    "asserts_failed",
    "failure_records",
}
API = ("init_rc", "registration_rc", "run_rc", "api_rc", "cleanup_rc")
DIAGNOSTIC = re.compile(
    r"ERROR: (?:AddressSanitizer|LeakSanitizer)|AddressSanitizer:DEADLYSIGNAL|runtime error:"
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def thr_fields(text):
    lines = [line for line in text.splitlines() if line.startswith("THR_RESULT ")]
    require(len(lines) == 1, "Expected exactly one THR_RESULT")
    fields = {}
    for token in lines[0].split()[1:]:
        match = re.fullmatch(r"([a-z_]+)=(-?[0-9]+)", token)
        require(match is not None, "Malformed THR_RESULT token")
        key, value = match.groups()
        require(key not in fields, "Duplicate THR_RESULT field")
        fields[key] = int(value)
    require(set(fields) == KEYS, "Unexpected THR_RESULT schema")
    return fields


def validate_thr(text, rc, suites, tests):
    f = thr_fields(text)
    require(rc in (0, 1) and f["rc"] == rc, "Unaccepted or inconsistent exit code")
    require(all(v >= 0 for v in f.values()), "Negative counter")
    require(all(f[k] == 0 for k in API), "CUnit API error")
    for label, expected in (("suites", suites), ("tests", tests)):
        require(expected > 0, "Invalid expected count")
        for key in ("expected_" + label, "registered_" + label, label + "_run"):
            require(f[key] == expected, "Unexpected count: " + key)
        require(f[label + "_failed"] <= expected, "Invalid failed count")
    require(
        f["asserts"] > 0 and f["asserts_failed"] <= f["asserts"],
        "Invalid assertion count",
    )
    require(
        bool(rc)
        == any(
            f[k]
            for k in (
                "suites_failed",
                "tests_failed",
                "asserts_failed",
                "failure_records",
            )
        ),
        "Failure status mismatch",
    )
    require(not DIAGNOSTIC.search(text), "Sanitizer diagnostic in CUnit output")
    return f


# A bare DEADLYSIGNAL or mismatched diagnostic is not a confirmed product finding.
ASAN_FINDING = re.compile(
    r"ERROR: (?:AddressSanitizer: (?:heap-buffer-overflow|stack-buffer-overflow|"
    r"global-buffer-overflow|dynamic-stack-buffer-overflow|heap-use-after-free|"
    r"stack-use-after-return|stack-use-after-scope|stack-buffer-underflow|"
    r"stack-overflow|attempting double-free|attempting free on address|"
    r"alloc-dealloc-mismatch|new-delete-type-mismatch|use-after-poison)\b|"
    r"LeakSanitizer: detected memory leaks)"
)
UBSAN_FINDING = re.compile(r"[^\s:]+:[0-9]+:[0-9]+: runtime error: [^\r\n]+")


def classify_runner(text, rc, suites, tests, profile):
    """Return 0/1 for valid THR, 3 for evidenced sanitizer failure, else 2."""
    if DIAGNOSTIC.search(text):
        if not 0 < rc < 124:
            return 2
        asan = ASAN_FINDING.search(text)
        ubsan = UBSAN_FINDING.search(text)
        if profile == "asan" and asan and "runtime error:" not in text:
            return 3
        if (
            profile == "ubsan"
            and ubsan
            and not re.search(r"AddressSanitizer|LeakSanitizer", text)
        ):
            return 3
        return 2
    try:
        validate_thr(text, rc, suites, tests)
    except ValueError:
        return 2
    return rc


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def inventory(root):
    require(root.is_dir() and not root.is_symlink(), "Invalid evidence root")
    files = set()
    for path in root.rglob("*"):
        require(not path.is_symlink(), "Symlink in evidence")
        if path.is_file():
            name = path.relative_to(root).as_posix()
            require(
                re.fullmatch(r"[A-Za-z0-9_./+ -]+", name) is not None,
                "Unsafe evidence name",
            )
            require(not name.endswith((".deb", ".ddeb")), "Unexpected package output")
            if name != "SHA256SUMS":
                files.add(name)
        else:
            require(path.is_dir(), "Nonregular evidence entry")
    return files


def write_manifest(root):
    lines = [f"{digest(root / name)}  ./{name}\n" for name in sorted(inventory(root))]
    (root / "SHA256SUMS").write_text("".join(lines), encoding="ascii")


def verify_manifest(root):
    files = inventory(root)
    entries = {}
    for line in (root / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  \./([A-Za-z0-9_./+ -]+)", line)
        require(match is not None, "Malformed manifest")
        sha, name = match.groups()
        require(
            name in files and name not in entries,
            "Unexpected or duplicate manifest entry: " + name,
        )
        entries[name] = sha
    require(set(entries) == files and bool(files), "Incomplete manifest")
    for name, sha in entries.items():
        require(digest(root / name) == sha, "SHA256 mismatch: " + name)
    return len(files)


def load_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "Duplicate JSON key")
            result[key] = value
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def read_rc(path):
    text = path.read_text(encoding="ascii")
    require(
        re.fullmatch(r"(?:0|[1-9][0-9]{0,2})\n", text) is not None,
        "Malformed exit record",
    )
    rc = int(text)
    require(rc <= 255, "Exit out of range")
    return rc


def validate_asan_configuration(root, config):
    configure = (root / "build/configure.log.command").read_text()
    require(
        configure.startswith(
            "env ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 ./configure "
        ),
        "ASan configure-only leak exception missing",
    )
    config_log = (root / "build/config.log").read_text()
    for name in ("malloc", "realloc"):
        require(
            re.search(r"^#define HAVE_" + name.upper() + r" 1$", config, re.MULTILINE)
            and re.search(
                r"^ac_cv_func_" + name + r"_0_nonnull=yes$", config_log, re.MULTILINE
            )
            and not re.search(
                r"^#define " + name + r"\s+rpl_" + name + r"\b", config, re.MULTILINE
            ),
            "Invalid ASan allocation probe: " + name,
        )


def validate_build_evidence(root, profile, mode):
    paths = [
        "environment/os-release",
        "environment/status",
        "environment/packages.tsv",
        "environment/toolchain.txt",
        "build/config.h",
        "build/config.log",
        "build/config.status",
        "build/requested-flags.txt",
        "build/quilt-applied.txt",
        "build/debian-series",
        "build/rijndael-source.sha256",
        "build/base64-source.sha256",
        "reports/elf-sha256.txt",
    ]
    if mode == "thr":
        paths += [
            "build/THR_SHA256SUMS",
            "build/thr-series",
            "build/thr-patched-source.sha256",
        ]
    for name in paths:
        require(
            (root / name).is_file() and (root / name).stat().st_size > 0,
            "Missing build evidence: " + name,
        )
    require(
        (root / "build/rijndael-source.sha256").read_bytes()
        == b"9f079739c11af72edf11fdc697a8396bb42e7b80ba1503fd7b5a80d7e8b12531  lib/rijndael.c\n",
        "Unexpected Rijndael source hash evidence",
    )
    require(mode in ("raw", "thr"), "Unexpected build mode")
    base64_sha = {
        "raw": "7af679347ff40ffc020bb12cbc70900a5acdd573ccd09e83c93deb9b8e8fe4ba",
        "thr": "2363d946c756a08f442e92c7ab80a0216de7518a943c136864c8cff996dbf29e",
    }[mode]
    require(
        (root / "build/base64-source.sha256").read_bytes()
        == (base64_sha + "  lib/base64.c\n").encode("ascii"),
        "Unexpected Base64 source hash evidence",
    )
    for name in ("dependencies", "quilt", "autoreconf", "configure", "compile"):
        log = root / "build" / (name + ".log")
        require(
            log.is_file()
            and Path(str(log) + ".command").stat().st_size > 0
            and read_rc(Path(str(log) + ".exit")) == 0,
            "Build command not verified: " + name,
        )
    config = (root / "build/config.h").read_text(encoding="utf-8")
    for macro in (
        "HAVE_C_UNIT_TESTS",
        "FIREWALL_IPTABLES",
        "USE_LIBPCAP",
        "USE_FILE_CACHE",
        "HAVE_EXECVP",
        "HAVE_LIBGPGME",
    ):
        require(
            re.search(r"^#define " + macro + r" 1$", config, re.MULTILINE),
            "Missing config macro: " + macro,
        )
    if profile == "asan":
        validate_asan_configuration(root, config)
    for macro in (
        "NO_DIGEST_CACHE",
        "USE_LIBNETFILTER_QUEUE",
        "FUZZING_INTERFACES",
        "AFL_FUZZING",
    ):
        require(
            not re.search(r"^#define " + macro + r"(?:\s|$)", config, re.MULTILINE),
            "Unexpected config macro: " + macro,
        )
    for macro, active in (("HAVE_LIBFIU", "fiu"), ("CODE_COVERAGE", "coverage")):
        require(
            bool(re.search(r"^#define " + macro + r" 1$", config, re.MULTILINE))
            == (profile == active),
            "Unexpected profile macro: " + macro,
        )
    for name in list(RUNNERS) + ["libfko.so.3.0.0"]:
        elf = (root / "reports" / (name + ".elf.txt")).read_text(encoding="utf-8")
        require(
            "ELF Header:" in elf and re.search(r"Class:\s+ELF64", elf),
            "Invalid ELF evidence: " + name,
        )
        require(
            ("__asan_" in elf) == (profile == "asan"),
            "Unexpected ASan evidence: " + name,
        )
        require(
            ("__ubsan_handle_" in elf) == (profile == "ubsan"),
            "Unexpected UBSan evidence: " + name,
        )
        if profile == "fiu" and name == "libfko.so.3.0.0":
            require(re.search(r"fiu_(fail|init)", elf), "Missing FIU symbols")
    if profile == "coverage":
        for name in ("gcno.txt", "gcda.txt", "coverage.info", "coverage-summary.log"):
            require(
                (root / "reports" / name).stat().st_size > 0,
                "Missing coverage report: " + name,
            )
        require(
            re.search(
                r"^DA:[0-9]+,[1-9][0-9]*(?:,|$)",
                (root / "reports/coverage.info").read_text(),
                re.MULTILINE,
            ),
            "No executed product coverage line",
        )


def validate_core(root, profile, mode, rc, identities):
    verify_manifest(root)
    result = load_json(root / "result.json")
    require(
        result["schema_version"] == 1
        and result["profile"] == profile
        and result["mode"] == mode,
        "Core identity mismatch",
    )
    require(
        type(result["exit_code"]) is int
        and result["exit_code"] == rc == read_rc(root / "TEST_EXIT_CODE"),
        "Core exit mismatch",
    )
    require(
        result["release_qualified"] is False
        and result["controls_status"] == "NOT_IMPLEMENTED",
        "Unexpected core contract",
    )
    for name, value in identities.items():
        require(
            (root / "metadata" / name).read_text(encoding="ascii") == value + "\n",
            "Identity mismatch: " + name,
        )
    require(
        (root / "metadata/RUNNER_VERSION").read_text(encoding="ascii") == "1.0.6\n",
        "Unexpected runner version",
    )
    require(result["stage"] == "complete", "Core incomplete: " + result["stage"])
    validate_build_evidence(root, profile, mode)
    if mode == "raw":
        require(
            profile == "cunit" and rc == 0 and result["status"] == "RAW_COLLECTED",
            "Raw run incomplete",
        )
        for name in RUNNERS:
            path = root / "tests" / (name + ".log")
            require(
                path.is_file()
                and Path(str(path) + ".command").stat().st_size > 0
                and read_rc(Path(str(path) + ".exit")) < 124,
                "Invalid raw observation",
            )
        return "RAW_OBSERVATION"
    statuses = {0: "COLLECTED", 1: "FAIL_TEST", 3: "FAIL_SANITIZER"}
    require(mode == "thr" and rc in statuses, "Core execution not accepted")
    require(result["status"] == statuses[rc], "Core status mismatch")
    verdicts = []
    for name, (suites, tests) in RUNNERS.items():
        path = root / "tests" / (name + ".log")
        command = Path(str(path) + ".command").read_text()
        require(bool(command.strip()), "Runner command missing")
        if profile == "asan":
            require(
                command.startswith(
                    "env ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 bash "
                ),
                "ASan test-time leak checks missing",
            )
        elif profile == "ubsan":
            require(
                command.startswith(
                    "env UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 bash "
                ),
                "UBSan test-time options missing",
            )
        runner_rc = read_rc(Path(str(path) + ".exit"))
        verdict = classify_runner(
            path.read_text(encoding="utf-8"), runner_rc, suites, tests, profile
        )
        require(verdict != 2, "Invalid runner evidence: " + name)
        require(
            read_rc(Path(str(path) + ".validation")) == verdict,
            "Runner validation mismatch",
        )
        verdicts.append(verdict)
    aggregate = 3 if 3 in verdicts else int(1 in verdicts)
    require(aggregate == rc, "Aggregate exit mismatch")
    return {0: "CORE_PASS", 1: "FAIL_TEST", 3: "FAIL_SANITIZER"}[rc]


def validate_control_logs(root, profile):
    def observation(name, expected_command=None):
        rc = read_rc(root / (name + ".exit"))
        text = (root / (name + ".log")).read_text(encoding="utf-8", errors="replace")
        command = load_json(root / (name + ".command.json"))
        require(
            isinstance(command, list)
            and bool(command)
            and all(isinstance(v, str) for v in command),
            "Invalid command evidence",
        )
        if expected_command is not None:
            require(command == expected_command, "Unexpected control command: " + name)
        return rc, text

    def clean(name):
        rc, text = observation(name)
        require(rc == 0 and not DIAGNOSTIC.search(text), "Control not clean: " + name)
        return text

    clean("cunit-control-build")
    for mode, expected in (
        ("pass", 0),
        ("fail", 1),
        ("empty", 2),
        ("overflow", 2),
        ("duplicate", 2),
        ("zero-asserts", 2),
    ):
        rc, text = observation("cunit-" + mode)
        require(
            rc == expected and not DIAGNOSTIC.search(text),
            "CUnit control mismatch: " + mode,
        )
        if expected in (0, 1):
            f = validate_thr(text, rc, 1, 1)
            require(
                f["asserts"] == 1 and f["asserts_failed"] == expected,
                "Unexpected control assertion count",
            )
        else:
            f = thr_fields(text)
            require(
                f["rc"] == 2 and f["init_rc"] == 0 and f["cleanup_rc"] == 0,
                "Control harness error mismatch",
            )
            if mode == "zero-asserts":
                require(
                    f["registration_rc"] == 0
                    and f["tests_run"] == 1
                    and f["asserts"] == 0,
                    "Zero assertion control did not execute",
                )
            else:
                require(
                    f["registration_rc"] != 0 and f["tests_run"] == 0,
                    "Registration error not demonstrated",
                )
    require(observation("process-signal")[0] == 143, "Signal not detected")
    require(observation("process-timeout")[0] == 124, "Timeout not detected")
    if profile in ("asan", "ubsan"):
        clean("sanitizer-control-build")
        clean("sanitizer-clean")
        rc, text = observation("sanitizer-overflow")
        marker = (
            "ERROR: AddressSanitizer: heap-buffer-overflow"
            if profile == "asan"
            else "runtime error: signed integer overflow"
        )
        require(
            0 < rc < 124 and marker in text, "Missing sanitizer overflow diagnostic"
        )
        if profile == "asan":
            rc, text = observation("sanitizer-free", ["./sanitizer-control", "free"])
            require(rc == 0 and not text, "Allocation/free control not clean")
            rc, text = observation("sanitizer-leak", ["./sanitizer-control", "leak"])
            require(rc == 87, "Unexpected leak control exit")
            headers = re.findall(
                r"^==[0-9]+==ERROR: LeakSanitizer: detected memory leaks$",
                text,
                re.MULTILINE,
            )
            require(
                len(headers) == 1 and text.count("ERROR:") == 1,
                "Missing or ambiguous leak diagnostic",
            )
            require(
                re.findall(r"^Direct leak of .*", text, re.MULTILINE)
                == ["Direct leak of 32 byte(s) in 1 object(s) allocated from:"]
                and re.findall(r"^SUMMARY:.*", text, re.MULTILINE)
                == ["SUMMARY: AddressSanitizer: 32 byte(s) leaked in 1 allocation(s)."]
                and "Indirect leak of" not in text,
                "Unexpected leak size or allocation count",
            )
            require(
                not re.search(
                    r"DEADLYSIGNAL|runtime error:|fatal error|CHECK failed|WARNING:",
                    text,
                    re.IGNORECASE,
                ),
                "Unexpected sanitizer runtime diagnostic",
            )
    elif profile == "fiu":
        clean("fiu-control-build")
        require(
            "FIU_CONTROL clean=1 injected=1 reset=1" in clean("fiu-cycle").splitlines(),
            "Missing FIU cycle",
        )
    elif profile == "coverage":
        clean("coverage-control-build")
        clean("coverage-executed")
        require(
            re.search(r"Lines executed:[1-9][0-9.]*%", clean("coverage-gcov")),
            "Missing executed lines",
        )
        data = load_json(root / "coverage-data.json")
        for key in ("gcno", "gcda"):
            name = data[key]
            require(
                re.fullmatch(r"[A-Za-z0-9_.-]+\." + key, name) is not None,
                "Invalid coverage data path",
            )
            require((root / name).stat().st_size > 0, "Empty coverage data")
        require(
            any(
                re.search(
                    r"^\s*[1-9][0-9]*:\s*[1-9][0-9]*:", p.read_text(), re.MULTILINE
                )
                for p in root.glob("*.gcov")
            ),
            "No executed source line in gcov report",
        )


def validate_controls(root, profile, rc, core_sha):
    verify_manifest(root)
    result = load_json(root / "result.json")
    require(
        result
        == {
            "schema_version": 1,
            "profile": profile,
            "status": "CONTROLS_PASS",
            "exit_code": 0,
            "error": None,
            "core_manifest_sha256": core_sha,
        }
        and rc == 0,
        "Controls did not pass",
    )
    validate_control_logs(root, profile)
    return "CONTROLS_PASS"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("profile", choices=PROFILES)
    parser.add_argument("mode", choices=("raw", "thr"))
    parser.add_argument("exit_code", type=int)
    parser.add_argument("product_commit")
    parser.add_argument("product_sha256")
    parser.add_argument("harness_commit")
    parser.add_argument("harness_sha256")
    parser.add_argument("--controls", type=Path)
    parser.add_argument("--controls-exit", type=int)
    args = parser.parse_args()
    identities = {
        name.upper(): getattr(args, name)
        for name in (
            "product_commit",
            "product_sha256",
            "harness_commit",
            "harness_sha256",
        )
    }
    try:
        for key, value in identities.items():
            require(
                re.fullmatch(
                    rf"[0-9a-f]{{{40 if key.endswith('COMMIT') else 64}}}", value
                )
                is not None,
                "Invalid expected identity",
            )
        verdict = validate_core(
            args.core, args.profile, args.mode, args.exit_code, identities
        )
        if args.controls is not None or args.controls_exit is not None:
            require(
                args.mode == "thr"
                and args.controls is not None
                and args.controls_exit is not None,
                "Incomplete controls arguments",
            )
            print(
                validate_controls(
                    args.controls,
                    args.profile,
                    args.controls_exit,
                    digest(args.core / "SHA256SUMS"),
                )
            )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"CORE_INVALID: {exc}", file=sys.stderr)
        return 2
    print(verdict)
    return {"CORE_PASS": 0, "FAIL_TEST": 1, "RAW_OBSERVATION": 0, "FAIL_SANITIZER": 3}[
        verdict
    ]


if __name__ == "__main__":
    sys.exit(main())
