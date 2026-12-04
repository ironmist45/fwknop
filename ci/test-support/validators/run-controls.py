# SPDX-License-Identifier: GPL-2.0-or-later
"""Run isolated controls after the THR core build, not product tests."""

import argparse
import json
import os
import resource
import shlex
import subprocess
import sys
from pathlib import Path

from validate import (
    PROFILES,
    digest,
    require,
    validate_control_logs,
    verify_manifest,
    write_manifest,
)

ROOT = Path("/work/test-build")
OUT = Path("/work/control-out")
CORE = Path("/work/out")
SUPPORT = ROOT / "harness/ci/test-support"


def run(name, args, seconds=30):
    path = OUT / (name + ".log")
    (OUT / (name + ".command.json")).write_text(json.dumps(args) + "\n")
    with path.open("wb") as stream:
        rc = subprocess.run(
            ["timeout", "--kill-after=5s", str(seconds)] + args,
            cwd=str(ROOT / "controls"),
            stdout=stream,
            check=False,
            stderr=subprocess.STDOUT,
        ).returncode
    # GNU timeout normally returns shell-style status; preserve direct signal as well.
    rc = 128 - rc if rc < 0 else rc
    (OUT / (name + ".exit")).write_text(str(rc) + "\n")
    print(f"{name}: exit={rc}", flush=True)
    return rc


def build(name, flags, sources, libs):
    args = ["gcc"] + flags + [str(path) for path in sources] + libs + ["-o", name]
    require(run(name + "-build", args, 60) == 0, "Control build failed: " + name)


def execute(profile):
    require(os.getuid() == 10001 and os.getgid() == 10001, "Expected builder identity")
    require(
        Path("/etc/os-release").read_text().find('VERSION_ID="18.04"') >= 0,
        "Expected Bionic",
    )
    require(
        Path(__file__).resolve() == SUPPORT / "validators/run-controls.py",
        "Unexpected harness path",
    )
    require((CORE / "result.json").is_file(), "Core result missing")
    verify_manifest(CORE)
    core = json.loads((CORE / "result.json").read_text())
    require(
        core["profile"] == profile
        and core["mode"] == "thr"
        and core["stage"] == "complete",
        "Core build incomplete or mismatched",
    )
    require(not (ROOT / "controls").exists(), "Control workspace already exists")
    (ROOT / "controls").mkdir(mode=0o700)
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.environ.update(
        LC_ALL="C",
        LANG="C",
        TZ="UTC",
        PATH="/usr/bin:/bin:/usr/sbin:/sbin",
        HOME=str(ROOT / "home"),
        TMPDIR=str(ROOT / "tmp"),
        GNUPGHOME=str(ROOT / "home/gnupg"),
    )
    for key in (
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "ASAN_OPTIONS",
        "LSAN_OPTIONS",
        "UBSAN_OPTIONS",
        "FIU_ENABLE",
        "FIU_CTRL_FIFO",
        "GCOV_PREFIX",
        "GCOV_PREFIX_STRIP",
    ):
        os.environ.pop(key, None)
    flags = {}
    for line in (CORE / "build/requested-flags.txt").read_text().splitlines():
        key, value = line.split("=", 1)
        require(
            key in ("CFLAGS", "CPPFLAGS", "LDFLAGS") and key not in flags,
            "Unexpected build flags",
        )
        flags[key] = shlex.split(value)
    base = flags["CPPFLAGS"] + flags["CFLAGS"] + flags["LDFLAGS"]
    common = ROOT / "source/common"
    control = SUPPORT / "controls"
    extra = []
    if profile == "asan":
        extra = ["-fsanitize=address"]
        os.environ["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:exitcode=86"
        os.environ["LSAN_OPTIONS"] = "exitcode=87"
    elif profile == "ubsan":
        extra = ["-fsanitize=undefined", "-fno-sanitize-recover=undefined"]
        os.environ["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
    build(
        "cunit-control",
        base + extra + ["-DHAVE_C_UNIT_TESTS", "-I" + str(common)],
        [control / "cunit-control.c", common / "cunit_common.c"],
        ["-lcunit"],
    )
    for mode in ("pass", "fail", "empty", "overflow", "duplicate", "zero-asserts"):
        run("cunit-" + mode, ["./cunit-control", mode])
    run(
        "process-signal",
        [
            sys.executable,
            "-c",
            "import os, signal; os.kill(os.getpid(), signal.SIGTERM)",
        ],
    )
    run("process-timeout", ["sleep", "10"], 1)
    if profile in ("asan", "ubsan"):
        build(
            "sanitizer-control",
            base + extra + ["-O0"] + (["-DCONTROL_ASAN"] if profile == "asan" else []),
            [control / "sanitizer-control.c"],
            [],
        )
        for mode in (
            ("clean", "overflow", "free", "leak")
            if profile == "asan"
            else ("clean", "overflow")
        ):
            run("sanitizer-" + mode, ["./sanitizer-control", mode])
    elif profile == "fiu":
        build(
            "fiu-control",
            base + ["-DFIU_ENABLE"],
            [control / "fiu-control.c"],
            ["-lfiu"],
        )
        run("fiu-cycle", ["./fiu-control"])
    elif profile == "coverage":
        # GCC 7 emits gcno/gcda named after the source for this single-source invocation.
        build(
            "coverage-control",
            base + ["--coverage", "-O0"],
            [control / "coverage-control.c"],
            [],
        )
        run("coverage-executed", ["./coverage-control"])
        workspace = ROOT / "controls"
        notes = sorted(workspace.glob("*.gcno"))
        data = sorted(workspace.glob("*.gcda"))
        require(
            len(notes) == len(data) == 1
            and all(p.stat().st_size > 0 for p in notes + data),
            "Missing fresh coverage data",
        )
        require(
            run(
                "coverage-gcov",
                [
                    "gcov-7",
                    "-b",
                    "-o",
                    str(notes[0]),
                    str(control / "coverage-control.c"),
                ],
            )
            == 0,
            "gcov failed",
        )
        (OUT / "coverage-data.json").write_text(
            json.dumps({"gcno": notes[0].name, "gcda": data[0].name}) + "\n"
        )
        for path in notes + data:
            (OUT / path.name).write_bytes(path.read_bytes())
        for path in workspace.glob("*.gcov"):
            (OUT / path.name).write_bytes(path.read_bytes())
    validate_control_logs(OUT, profile)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=PROFILES)
    args = parser.parse_args()
    OUT.mkdir(mode=0o700)
    status = "CONTROLS_FAIL"
    rc = 2
    error = None
    core_sha = None
    try:
        core_sha = digest(CORE / "SHA256SUMS")
        execute(args.profile)
        status = "CONTROLS_PASS"
        rc = 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        error = str(exc)
        print("CONTROL ERROR: " + error, file=sys.stderr)
    (OUT / "result.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "profile": args.profile,
                "status": status,
                "exit_code": rc,
                "error": error,
                "core_manifest_sha256": core_sha,
            },
            sort_keys=True,
            indent=2,
        )
        + "\n"
    )
    write_manifest(OUT)
    return rc


if __name__ == "__main__":
    sys.exit(main())
