"""Owner-maintained publisher signing-certificate baseline for Android APKs.

This is an advisory trust signal, not an install gate. The baseline is keyed by
exact GitHub repository and Android package name; only explicitly reviewed
certificate sets are accepted. Newly observed certificates are never enrolled
automatically.
"""
from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path
from typing import Any

TRUSTED_APK_SIGNERS_FILE = (
    Path(__file__).resolve().parent.parent
    / "scanner-config"
    / "trusted-apk-signers.json"
)
_REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_PACKAGE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MAX_SIGNER_SETS = 8
_MAX_CERTIFICATES_PER_SET = 3


def _valid_signer_sets(value: Any) -> list[list[str]] | None:
    if not isinstance(value, list) or not value or len(value) > _MAX_SIGNER_SETS:
        return None
    normalized: list[list[str]] = []
    for signer_set in value:
        if (
            not isinstance(signer_set, list)
            or not signer_set
            or len(signer_set) > _MAX_CERTIFICATES_PER_SET
        ):
            return None
        certs = [str(item).strip().lower() for item in signer_set]
        if any(not _SHA256.fullmatch(cert) for cert in certs):
            return None
        if len(set(certs)) != len(certs):
            return None
        normalized.append(sorted(certs))
    if len({tuple(items) for items in normalized}) != len(normalized):
        return None
    return normalized


def _load_policy(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None, "policy_missing"
    except (OSError, json.JSONDecodeError):
        return None, "policy_error"
    if (
        not isinstance(payload, dict)
        or payload.get("schema_version") != 1
        or not isinstance(payload.get("repositories"), dict)
    ):
        return None, "policy_error"
    return payload, None


def evaluate_trusted_apk_signer(
    *,
    repo: str,
    package_name: str | None,
    binary: dict[str, Any],
    policy_path: Path = TRUSTED_APK_SIGNERS_FILE,
) -> dict[str, Any]:
    """Compare verified APK signer fingerprints with a reviewed baseline."""
    if not isinstance(repo, str) or not _REPOSITORY.fullmatch(repo):
        return {"status": "policy_error", "reason": "invalid repository identity"}

    # A baseline comparison is meaningful only after cryptographic APK
    # signature verification and fingerprint extraction have succeeded.
    if binary.get("apk_signature") != "verified":
        return {"status": "unverified", "reason": "APK signing certificate was not verified"}
    signer_items = binary.get("apk_signers")
    if not isinstance(signer_items, list) or not signer_items:
        return {"status": "unverified", "reason": "APK signer fingerprints are unavailable"}
    actual_items = [
        str(item.get("certificate_sha256") or "").strip().lower()
        for item in signer_items if isinstance(item, dict)
    ]
    if (
        not actual_items
        or len(actual_items) != len(signer_items)
        or len(actual_items) > _MAX_CERTIFICATES_PER_SET
        or len(set(actual_items)) != len(actual_items)
        or any(not _SHA256.fullmatch(cert) for cert in actual_items)
    ):
        return {"status": "unverified", "reason": "APK signer fingerprints are malformed"}
    actual = sorted(actual_items)

    payload, policy_error = _load_policy(policy_path)
    if policy_error:
        return {"status": policy_error, "reason": "trusted APK signer policy is unavailable"}

    record = payload["repositories"].get(repo)
    if record is None:
        return {"status": "not_enrolled", "repository": repo}
    if not isinstance(record, dict):
        return {"status": "policy_error", "reason": "repository baseline must be an object"}

    configured_package = str(record.get("package_name") or "").strip()
    if not _PACKAGE.fullmatch(configured_package):
        return {"status": "policy_error", "reason": "baseline package_name is invalid"}

    reviewed_at = str(record.get("reviewed_at") or "").strip()
    try:
        date.fromisoformat(reviewed_at)
    except ValueError:
        return {"status": "policy_error", "reason": "baseline reviewed_at must be YYYY-MM-DD"}

    evidence_url = str(record.get("evidence_url") or "").strip()
    if not evidence_url.startswith("https://") or len(evidence_url) > 1000:
        return {"status": "policy_error", "reason": "baseline evidence_url must be HTTPS"}

    approved_sets = _valid_signer_sets(record.get("approved_signer_sets"))
    if approved_sets is None:
        return {"status": "policy_error", "reason": "approved_signer_sets is malformed"}

    if not isinstance(package_name, str) or not package_name.strip():
        return {"status": "package_identity_unavailable", "repository": repo}
    if package_name.strip() != configured_package:
        return {
            "status": "package_mismatch",
            "repository": repo,
            "expected_package_name": configured_package,
            "actual_package_name": package_name.strip(),
        }

    matched_index = next(
        (index for index, approved in enumerate(approved_sets) if actual == approved),
        None,
    )
    evidence = {
        "repository": repo,
        "package_name": configured_package,
        "reviewed_at": reviewed_at,
        "evidence_url": evidence_url,
        "actual_certificate_sha256": actual,
    }
    if matched_index is not None:
        return {
            "status": "match",
            **evidence,
            "approved_signer_set_index": matched_index,
        }
    return {
        "status": "mismatch",
        **evidence,
        "approved_signer_sets": approved_sets,
    }
