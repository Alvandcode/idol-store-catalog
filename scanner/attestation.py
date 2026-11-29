"""Cryptographic GitHub Artifact Attestation verification.

Uses GitHub CLI's verifier (Sigstore/TUF/transparency-log validation), not
hand-rolled signature parsing. Missing CLI or missing/invalid attestations
never count as a successful check.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

VERIFY_TIMEOUT_SECONDS = 90
MAX_OUTPUT_CHARS = 200_000


def verify_attestation(
    artifact_path: Path,
    *,
    repo: str,
    source_ref: str,
) -> dict[str, Any]:
    """Verify provenance for one downloaded artifact against its source repo/ref."""
    gh = shutil.which("gh")
    if not gh:
        return {
            "status": "unavailable",
            "available": False,
            "reason": "GitHub CLI (gh) is not installed",
        }

    expected_digest = _sha256(artifact_path)
    command = [
        gh, "attestation", "verify", str(artifact_path),
        "--repo", repo,
        "--signer-repo", repo,
        "--source-ref", source_ref,
        "--format", "json",
        "--jq", "map({verificationResult: {statement: {predicateType: .verificationResult.statement.predicateType, subject: .verificationResult.statement.subject}, signature: {certificate: {sourceRepositoryIdentifier: .verificationResult.signature.certificate.sourceRepositoryIdentifier, sourceRepository: .verificationResult.signature.certificate.sourceRepository, sourceRepositoryRef: .verificationResult.signature.certificate.sourceRepositoryRef, workflow: .verificationResult.signature.certificate.workflow}}}})",
        "--limit", "5",
    ]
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
        return {"status": "timeout", "available": True, "reason": "attestation verification timed out"}
    except OSError as exc:
        return {"status": "error", "available": True, "reason": f"{type(exc).__name__}: {exc}"[:300]}

    stdout = (completed.stdout or "")[:MAX_OUTPUT_CHARS]
    stderr = (completed.stderr or "")[:MAX_OUTPUT_CHARS]
    if completed.returncode != 0:
        # gh uses non-zero for both absent and invalid attestations. Do not
        # pretend those cases can be distinguished from human-readable text.
        return {
            "status": "unverified",
            "available": True,
            "reason": "GitHub CLI did not return a successful cryptographic verification",
            "exit_code": completed.returncode,
            "diagnostic": (stderr or stdout)[-1200:],
            "expected_source_ref": source_ref,
        }

    try:
        payload = json.loads(stdout)
    except (json.JSONDecodeError, TypeError):
        return {
            "status": "malformed_output",
            "available": True,
            "reason": "GitHub CLI returned non-JSON verification output",
        }
    if not isinstance(payload, list) or not payload:
        return {
            "status": "unverified",
            "available": True,
            "reason": "No verified attestation records were returned",
            "expected_source_ref": source_ref,
        }

    matched = []
    for record in payload[:5]:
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
        if digest_matches:
            certificate = ((verification.get("signature") or {}).get("certificate") or {})
            matched.append({
                "predicate_type": statement.get("predicateType"),
                "source_repository_identifier": certificate.get("sourceRepositoryIdentifier"),
                "source_repository": certificate.get("sourceRepository"),
                "source_repository_ref": certificate.get("sourceRepositoryRef"),
                "signer_workflow": certificate.get("workflow"),
            })

    if not matched:
        return {
            "status": "subject_mismatch",
            "available": True,
            "reason": "Verified attestation records did not bind to the downloaded file SHA-256",
            "expected_sha256": expected_digest,
            "expected_source_ref": source_ref,
        }

    return {
        "status": "verified",
        "available": True,
        "verification_method": "gh-attestation-verify",
        "sha256": expected_digest,
        "expected_source_ref": source_ref,
        "verified_records": matched,
    }


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
