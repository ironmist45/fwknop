"""Check the real child signal and assertion text for one synthetic mutant."""

import signal
import subprocess
import sys


def main():
    binary, label, *case = sys.argv[1:]
    result = subprocess.run(
        binary, check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    output = result.stdout.decode("utf-8", "replace")
    matched = any(
        "Assertion " in line and " failed" in line for line in output.splitlines()
    )
    if case:
        matched = (
            matched
            and case[0] + " expected=" in output
            and "Assertion `actual == wanted" in output
        )
    if result.returncode != -signal.SIGABRT or not matched:
        print(output, file=sys.stderr)
        sys.exit(
            f"[FAIL] {label} expected SIGABRT with assertion evidence, "
            f"returncode={result.returncode} matched={matched}"
        )
    print(f"[EXPECTED] SIGABRT (assertion rejected synthetic mutant) {label}")
    print(output.rstrip())


if __name__ == "__main__":
    main()
