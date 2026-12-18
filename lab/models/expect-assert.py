"""Validate a synthetic mutant against its reviewed assertion site."""

import re
import signal
import subprocess
import sys
from pathlib import Path


def main():
    binary, label, *case = sys.argv[1:]
    catalog = Path(__file__).with_name("expected-assertions.tsv")
    rows = [line.split("\t") for line in catalog.read_text().splitlines()]
    expected = {name: (site, expr) for name, site, expr in rows}
    if len(rows) != 35 or len(expected) != 35 or label not in expected:
        sys.exit(f"[FAIL] invalid assertion catalog or unknown mutant {label}")
    result = subprocess.run(
        binary, check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    output = result.stdout.decode("utf-8", "replace")
    assertions = re.findall(
        r"^check: (tests/[^:\n]+:\d+): [^\n]*: Assertion `(.*)' failed\.$",
        output,
        re.MULTILINE,
    )
    site, expr = expected[label]
    matched = assertions == [(site, expr)]
    if label.startswith("plan-envelope/"):
        matched = (
            matched
            and len(case) == 1
            and any(
                line.startswith(case[0] + " expected=") for line in output.splitlines()
            )
        )
    if result.returncode != -signal.SIGABRT or not matched:
        print(output, file=sys.stderr)
        sys.exit(
            f"[FAIL] {label} expected SIGABRT at {site} assert={expr!r} "
            f"returncode={result.returncode} matched={matched}"
        )
    script, mutant = label.split("/")
    if case:
        script = "plan-envelope/check-mutations.sh"
        mutant = case[0].split()[0] + "/" + mutant
    print(
        f"[EXPECTED] SIGABRT site={site} assert={expr!r} mutant={mutant} "
        f"child_status={128 - result.returncode} script={script} case={label}"
    )
    print(output.rstrip())


if __name__ == "__main__":
    main()
