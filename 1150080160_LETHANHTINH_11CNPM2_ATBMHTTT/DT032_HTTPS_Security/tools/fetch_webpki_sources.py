"""Fetch and pin Trust Stores Observatory data without executing its code."""

from __future__ import annotations

import argparse
import csv
import hashlib
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path


REPOSITORY_URL = "https://github.com/nabla-c0d3/trust_stores_observatory.git"
HISTORICAL_CUTOFF = "2023-07-31T00:00:00Z"


def run(command: list[str], cwd: Path | None = None) -> str:
    completed = subprocess.run(command, cwd=cwd, capture_output=True, text=True, encoding="utf-8")
    if completed.returncode:
        raise RuntimeError(
            f"Command failed ({completed.returncode}): {' '.join(command)}\n"
            f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
        )
    return completed.stdout.strip()


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def fetch(destination: Path) -> list[dict[str, str]]:
    destination.mkdir(parents=True, exist_ok=True)
    checkout = destination / "trust_stores_observatory"
    if checkout.exists():
        raise FileExistsError(f"Refusing to overwrite an existing repository: {checkout}")

    retrieved = datetime.now(timezone.utc).isoformat()
    run(["git", "clone", "--no-single-branch", REPOSITORY_URL, str(checkout)])
    run(["git", "-C", str(checkout), "remote", "show", "origin"])
    default_ref = run(["git", "-C", str(checkout), "symbolic-ref", "refs/remotes/origin/HEAD"])
    latest = run(["git", "-C", str(checkout), "rev-parse", default_ref])
    historical = run([
        "git", "-C", str(checkout), "rev-list", "--first-parent", "-1",
        f"--before={HISTORICAL_CUTOFF}", default_ref,
    ])
    if not historical:
        raise RuntimeError(f"No first-parent commit exists before {HISTORICAL_CUTOFF}")

    rows = []
    for label, revision in (("historical_2023_cutoff", historical), ("latest_default_branch", latest)):
        commit = run(["git", "-C", str(checkout), "show", "-s", "--format=%H", revision])
        commit_time = run(["git", "-C", str(checkout), "show", "-s", "--format=%cI", revision])
        listing = run(["git", "-C", str(checkout), "ls-tree", "-r", "--name-only", revision])
        archive = destination / f"{label}_{commit[:12]}.zip"
        run(["git", "-C", str(checkout), "archive", "--format=zip", f"--output={archive}", revision])
        rows.append({
            "snapshot": label,
            "repository_url": REPOSITORY_URL,
            "commit": commit,
            "commit_time_utc": commit_time,
            "fixed_tree_url": f"https://github.com/nabla-c0d3/trust_stores_observatory/tree/{commit}",
            "downloaded_at_utc": retrieved,
            "archive_path": str(archive),
            "archive_sha256": sha256(archive),
            "tree_file_count": str(len(listing.splitlines())),
            "license_path": f"{archive.name}:LICENSE",
        })
    manifest = destination / "download_manifest.csv"
    with manifest.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, default=Path("paper_reproduction/downloads"))
    args = parser.parse_args()
    try:
        for row in fetch(args.destination.resolve()):
            print(f"{row['snapshot']}: {row['commit']} {row['commit_time_utc']} SHA256={row['archive_sha256']}")
        print(f"Manifest: {args.destination.resolve() / 'download_manifest.csv'}")
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"SOURCE_FETCH_ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    main()
