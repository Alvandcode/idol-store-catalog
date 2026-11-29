"""Manual, network-backed smoke test for real GitHub artifact attestations.

The positive fixture uses a trusted reusable workflow and an explicitly pinned
branch source ref, even though the release itself is tagged. The negative
fixture has no attestation. Files are downloaded and hashed but never extracted
or executed.
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

import scanner.attestation as attestation
from scanner.github_client import GitHubClient

POSITIVE = {
    "repo": "cli/cli",
    "release_tag_ref": "refs/tags/v2.103.3",
    "source_ref": "refs/heads/trunk",
    "signer_repo": "cli/cli",
    "workflow": ".github/workflows/deployment.yml",
    "url": "https://github.com/cli/cli/releases/download/v2.103.3/gh_2.103.3_linux_amd64.tar.gz",
    "sha256": "4c806978ffce1cec70853302a56d70ac6da4f19bae7adca4e1a8ab00633dd91d",
}
NEGATIVE = {
    "repo": "2dust/v2rayNG",
    "source_ref": "refs/tags/2.3.15",
    "url": "https://github.com/2dust/v2rayNG/releases/download/2.3.15/v2rayNG_2.3.15-fdroid_arm64-v8a.apk",
    "sha256": "00062932a45dfa609c40f02bc7af4753dc9b4811da7ebf675804d66948a6ebd9",
}
MAX_DOWNLOAD_BYTES = 100 * 1024 * 1024


def download_and_check(client: GitHubClient, item: dict, path: Path) -> None:
    data = client.download(item["url"], MAX_DOWNLOAD_BYTES)
    actual = hashlib.sha256(data).hexdigest()
    if actual != item["sha256"]:
        raise RuntimeError(f"release digest mismatch for {item['repo']}: {actual}")
    path.write_bytes(data)


def main() -> int:
    if not attestation.shutil.which("gh"):
        raise RuntimeError("GitHub CLI is required for the real attestation smoke test")

    client = GitHubClient()
    with tempfile.TemporaryDirectory(prefix="attestation-smoke-") as tmp:
        root = Path(tmp)
        positive_file = root / "gh-release.tar.gz"
        negative_file = root / "v2rayng-release.apk"
        download_and_check(client, POSITIVE, positive_file)
        download_and_check(client, NEGATIVE, negative_file)

        policy = root / "trusted-signers.json"
        policy.write_text(json.dumps({
            "schema_version": 1,
            "repositories": {
                POSITIVE["repo"]: [{
                    "repository": POSITIVE["signer_repo"],
                    "workflow": POSITIVE["workflow"],
                    "source_ref": POSITIVE["source_ref"],
                }]
            },
        }), encoding="utf-8")
        original_policy = attestation.TRUSTED_SIGNERS_FILE
        attestation.TRUSTED_SIGNERS_FILE = policy
        try:
            positive = attestation.verify_attestation(
                positive_file,
                repo=POSITIVE["repo"],
                source_ref=POSITIVE["release_tag_ref"],
            )
            if positive.get("status") != "verified":
                raise RuntimeError(
                    "expected a real verified attestation, got: "
                    + json.dumps(positive, ensure_ascii=False)
                )

            negative = attestation.verify_attestation(
                negative_file, repo=NEGATIVE["repo"], source_ref=NEGATIVE["source_ref"]
            )
            if negative.get("status") != "unverified":
                raise RuntimeError(
                    "expected missing attestation to be unverified, got: "
                    + json.dumps(negative, ensure_ascii=False)
                )
        finally:
            attestation.TRUSTED_SIGNERS_FILE = original_policy

    print(json.dumps({
        "positive": {
            "repo": POSITIVE["repo"],
            "status": positive["status"],
            "expected_source_ref": positive.get("expected_source_ref"),
            "signer_repository": positive.get("signer_repository"),
            "signer_workflow_policy": positive.get("signer_workflow_policy"),
        },
        "negative": {
            "repo": NEGATIVE["repo"],
            "status": negative["status"],
        },
        "artifact_execution": False,
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
