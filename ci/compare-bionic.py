"""Compare binary package manifests without extracting previous workflow artifacts."""

import hashlib
import io
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

PACKAGES = {"fwknop-server", "fwknop-client", "libfko3", "libfko3-dev", "libfko-doc"}
BRANCHES = {
    "backport/bionic",
    "audit/bionic4-warning-remediation",
    "feature/bionic5-digest-cache",
}


def api(path):
    return subprocess.check_output(
        ["gh", "api", "repos/" + os.environ["GITHUB_REPOSITORY"] + "/actions/" + path],
        timeout=45,
    )


def packages(read, sha):
    if (
        read("SOURCE_COMMIT").strip() != sha.encode()
        or read("BUILD_EXIT_CODE").strip() != b"0"
    ):
        raise ValueError("wrong source or incomplete build")
    result = {}
    for line in read("SHA256SUMS").decode().splitlines():
        if not line.endswith(".deb"):
            continue
        match = re.fullmatch(r"([0-9a-f]{64})  \./([a-z0-9-]+)_([^/]+)\.deb", line)
        if not match or match[2] in result:
            raise ValueError("ambiguous binary package manifest")
        result[match[2]] = match[1]
    if set(result) != PACKAGES:
        raise ValueError("expected exactly five binary packages")
    return result


def archived(run):
    listing = json.loads(api(f"runs/{run['id']}/artifacts?per_page=100"))
    name = f"fwknop-bionic-amd64-{run['id']}-{run['run_attempt']}"
    (artifact,) = [
        a for a in listing["artifacts"] if a["name"] == name and not a["expired"]
    ]
    if artifact["size_in_bytes"] > 100 * 1024 * 1024:
        raise ValueError("archive size limit")
    data = api(f"artifacts/{artifact['id']}/zip")
    digest = artifact.get("digest")
    if digest and digest != "sha256:" + hashlib.sha256(data).hexdigest():
        raise ValueError("artifact digest mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:

        def read(key):
            (entry,) = [
                e for e in archive.infolist() if e.filename == "packages/" + key
            ]
            if entry.file_size > 1024 * 1024:
                raise ValueError("manifest size limit")
            return archive.read(entry)

        return packages(read, run["head_sha"])


def compare(old, new, current=None):
    a, b = old["head_sha"], new["head_sha"]
    if not all(re.fullmatch("[0-9a-f]{40}", sha) for sha in (a, b)):
        raise ValueError("invalid commit")
    print(f"Previous: build #{old['run_number']} commit {a[:12]}")
    print(f"Current:  build #{new['run_number']} commit {b[:12]}")
    files = subprocess.check_output(
        ["git", "diff", "--name-only", "-z", a, b, "--"]
    ).decode(errors="replace")
    print(
        "Files changed (Git):",
        json.dumps(files.rstrip("\0").split("\0") if files else []),
    )
    previous = archived(old)
    latest = (
        archived(new)
        if current is None
        else packages(lambda key: (current / key).read_bytes(), b)
    )
    for label, changed in [("Changed", True), ("Unchanged", False)]:
        print(
            label + " (.deb SHA256):",
            ", ".join(
                sorted(p for p in PACKAGES if (previous[p] != latest[p]) == changed)
            )
            or "none",
        )


def main():
    print("--- DIFF vs previous successful build ---")
    if len(sys.argv) == 3:
        old, new = [json.loads(api(f"runs/{int(n)}")) for n in sys.argv[1:]]
        if (
            old["workflow_id"] != new["workflow_id"]
            or old["head_branch"] != new["head_branch"]
        ):
            raise ValueError("different workflows or branches")
        compare(old, new)
        return
    current = json.loads(api("runs/" + os.environ["GITHUB_RUN_ID"]))
    branch = os.environ["GITHUB_REF_NAME"]
    if (
        branch not in BRANCHES
        or current["head_branch"] != branch
        or current["head_sha"] != os.environ["GITHUB_SHA"]
    ):
        raise ValueError("unexpected branch or commit")
    query = f"workflows/{current['workflow_id']}/runs?branch={branch}&status=success&per_page=100"
    runs = json.loads(api(query))["workflow_runs"]
    old = max(
        (
            r
            for r in runs
            if r["run_number"] < current["run_number"]
            and r["head_branch"] == branch
            and r["head_repository"]["full_name"] == os.environ["GITHUB_REPOSITORY"]
        ),
        key=lambda r: r["run_number"],
        default=None,
    )
    if old is None:
        print(f"No previous successful run found for {branch}. Comparison skipped.")
        return
    compare(old, current, Path(os.environ["ARTIFACT_ROOT"]) / "packages")


if __name__ == "__main__":
    try:
        main()
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
        zipfile.BadZipFile,
    ) as error:
        print(f"Package comparison UNAVAILABLE ({type(error).__name__})")
        sys.exit(1)
