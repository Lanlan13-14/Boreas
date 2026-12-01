#!/usr/bin/env python3
"""Write exact candidate/build provenance after verifier and locked build succeed."""
import hashlib
import json
from pathlib import Path
import sys

from pre10_perf_common import dump, run

output = Path(sys.argv[1]).resolve()
review = json.loads(Path("tools/dependencies/openssl-review.json").read_text())

def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


dump(output / "manifest.json", {
    "source_sha": run("git", "rev-parse", "HEAD"),
    "binary_sha256": digest(output / "boreas"),
    "openssl_commit": review.get("fixed_commit", {}).get("sha", "openssl-" + review["version"]),
    "openssl_archive_sha256": review.get("fixed_commit", {}).get("archive_sha256", review["configuration_review"]["release_sha256"]),
    "openssl_version": review.get("fixed_commit", {}).get("version", review["version"]),
    "openssl_options": review["configuration_review"]["required_options"],
    "openssl_verified": True, "crypto_features": "openssl-inner-tls", "cargo_locked": True,
    "evidence_sha256": {name: digest(output / name)
                        for name in ("openssl-build.txt", "openssl-runtime.txt")}})
