"""Cryptographic GitHub Artifact Attestation verification.

Uses GitHub CLI's verifier (Sigstore/TUF/transparency-log validation), not
hand-rolled signature parsing. Missing CLI or missing/invalid attestations
never count as a successful check.

External reusable workflows are accepted only when an exact signer repository,
workflow path, and optional source ref are explicitly allow-listed.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

VERIFY_TIMEOUT_SECONDS = 90
MAX_OUTPUT_CHARS = 200_000
MAX_ATTESTATIONS_PER_CHECK = 5
MAX_TRUSTED_SIGNERS_PER_REPO = 5
TRUSTED_SIGNERS_FILE = (
    Path(__file__).resolve().parent.parent
    / "scanner-config"
    / "trusted-attestation-signers.json"
)
_REPO_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _valid_repository(value: str) -> bool:
    if not _REPO_PATTERN.fullmatch(value):
        return False
    owner, name = value.split("/", 1)
    return owner not in (".", "..") and name not in (".", "..")


def _valid_source_ref(value: str) -> bool:
    """Accept one exact branch/tag ref; reject wildcards and Git ref traversal."""
    if not isinstance(value, str) or not (
        value.startswith("refs/heads/") or value.startswith("refs/tags/")
    ):
        return False
    if (
        any(ord(char) < 32 or char.isspace() or char in "~^:?*[\\" for char in value)
        or value.endswith(("/", ".", ".lock"))
        or "//" in value
        or ".." in value
        or "@{" in value
    ):
        return False
    parts = value.split("/")
    return all(
        part not in ("", ".", "..")
        and not part.startswith(".")
        and not part.endswith((".", ".lock"))
        for part in parts
    )


def _trusted_signers(repo: str) -> tuple[list[dict[str, str]], str | None]:
    """Load exact trusted reusable-workflow identities for one source repo."""
    try:
        payload = json.loads(TRUSTED_SIGNERS_FILE.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return [], None
    except (OSError, json.JSONDecodeError) as exc:
        return [], f"trusted signer policy cannot be read: {type(exc).__name__}"

    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        return [], "trusted signer policy has an unsupported schema"
    repositories = payload.get("repositories")
    if not isinstance(repositories, dict):
        return [], "trusted signer policy repositories must be an object"

    entries = repositories.get(repo, [])
    if not isinstance(entries, list):
        return [], "trusted signer entries must be a list"
    if len(entries) > MAX_TRUSTED_SIGNERS_PER_REPO:
        return [], f"trusted signer count exceeds limit ({MAX_TRUSTED_SIGNERS_PER_REPO})"

    result: list[dict[str, str]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            return [], "trusted signer entry must be an object"
        signer_repo = str(entry.get("repository") or "").strip()
        workflow = str(entry.get("workflow") or "").strip()
        if not _valid_repository(signer_repo):
            return [], "trusted signer repository is invalid"
        parts = workflow.split("/")
        if (
            not workflow.startswith(".github/workflows/")
            or not workflow.endswith((".yml", ".yaml"))
            or any(part in ("", ".", "..") for part in parts)
            or "\\" in workflow
            or any(ord(char) < 32 for char in workflow)
        ):
            return [], "trusted signer workflow must be an exact .github/workflows YAML path"

        signer = {"repository": signer_repo, "workflow": workflow}
        if "source_ref" in entry:
            configured_ref = str(entry.get("source_ref") or "").strip()
            if not _valid_source_ref(configured_ref):
                return [], "trusted signer source_ref must be one exact refs/heads/* or refs/tags/* value"
            signer["source_ref"] = configured_ref
        result.append(signer)
    return result, None


def verify_attestation(
    artifact_path: Path,
    *,
    repo: str,
    source_ref: str,
) -> dict[str, Any]:
    """Verify provenance and exact artifact digest against a trusted signer."""
    gh = shutil.which("gh")
    if not gh:
        return {
            "status": "unavailable",
            "available": False,
            "reason": "GitHub CLI (gh) is not installed",
        }

    trusted, policy_error = _trusted_signers(repo)
    if policy_error:
        return {
            "status": "policy_error",
            "available": False,
            "reason": policy_error,
        }
    signer_options = trusted or [{"repository": repo, "workflow": "", "source_ref": source_ref}]
    expected_digest = _sha256(artifact_path)
    saw_subject_mismatch = False
    saw_malformed_output = False
    last_diagnostic = ""
    last_expected_source_ref = source_ref
    remaining_records = MAX_ATTESTATIONS_PER_CHECK

    for signer_index, signer in enumerate(signer_options):
        signers_after = len(signer_options) - signer_index - 1
        request_limit = max(1, remaining_records - signers_after)
        remaining_records -= request_limit
        signer_repo = signer["repository"]
        workflow = signer.get("workflow", "")
        expected_source_ref = signer.get("source_ref", source_ref)
        last_expected_source_ref = expected_source_ref
        command = [
            gh, "attestation", "verify", str(artifact_path),
            "--repo", repo,
            "--source-ref", expected_source_ref,
            "--format", "json",
            "--jq", "map({verificationResult: {statement: {predicateType: .verificationResult.statement.predicateType, subject: .verificationResult.statement.subject}, signature: {certificate: {sourceRepositoryIdentifier: .verificationResult.signature.certificate.sourceRepositoryIdentifier, sourceRepository: .verificationResult.signature.certificate.sourceRepository, sourceRepositoryRef: .verificationResult.signature.certificate.sourceRepositoryRef, workflow: .verificationResult.signature.certificate.workflow}}}})",
            "--limit", str(request_limit),
        ]
        if workflow:
            command.extend(["--signer-workflow", f"{signer_repo}/{workflow}"])
        else:
            command.extend(["--signer-repo", signer_repo])

        try:
            completed = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=VERIFY_TIMEOUT_SECONDS,
                shell=False,
            )
        except subprocess.TimeoutExpired:
            return {
                "status": "timeout",
                "available": True,
                "reason": "attestation verification timed out",
            }
        except OSError as exc:
            return {
                "status": "error",
                "available": True,
                "reason": f"{type(exc).__name__}: {exc}"[:300],
            }

        stdout = (completed.stdout or "")[:MAX_OUTPUT_CHARS]
        stderr = (completed.stderr or "")[:MAX_OUTPUT_CHARS]
        if completed.returncode != 0:
            last_diagnostic = (stderr or stdout)[-1200:]
            continue

        try:
            payload = json.loads(stdout)
        except (json.JSONDecodeError, TypeError):
            saw_malformed_output = True
            continue
        if not isinstance(payload, list) or not payload:
            continue

        for record in payload[:MAX_ATTESTATIONS_PER_CHECK]:
            if not isinstance(record, dict):
                continue
            verification = record.get("verificationResult") or {}
            statement = verification.get("statement") or {}
            subjects = statement.get("subject") or []
            digest_matches = any(
                str(((subject or {}).get("digest") or {}).get("sha256", "")).lower()
                == expected_digest
                for subject in subjects if isinstance(subject, dict)
            )
            if not digest_matches:
                saw_subject_mismatch = True
                continue

            certificate = ((verification.get("signature") or {}).get("certificate") or {})
            return {
                "status": "verified",
                "available": True,
                "verification_method": "gh-attestation-verify",
                "sha256": expected_digest,
                "expected_source_ref": expected_source_ref,
                "signer_repository": signer_repo,
                "signer_workflow_policy": workflow or "any workflow in same repository",
                "verified_records": [{
                    "predicate_type": statement.get("predicateType"),
                    "source_repository_identifier": certificate.get("sourceRepositoryIdentifier"),
                    "source_repository": certificate.get("sourceRepository"),
                    "source_repository_ref": certificate.get("sourceRepositoryRef"),
                    "signer_workflow": certificate.get("workflow"),
                }],
            }

    if saw_subject_mismatch:
        return {
            "status": "subject_mismatch",
            "available": True,
            "reason": "Verified attestation records did not bind to the downloaded file SHA-256",
            "expected_sha256": expected_digest,
            "expected_source_ref": last_expected_source_ref,
        }
    if saw_malformed_output:
        return {
            "status": "malformed_output",
            "available": True,
            "reason": "GitHub CLI returned non-JSON verification output",
        }
    return {
        "status": "unverified",
        "available": True,
        "reason": "No attestation passed the configured signer and source-ref policy",
        "expected_source_ref": last_expected_source_ref,
        "diagnostic": last_diagnostic,
    }


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
