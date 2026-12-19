"""Evidence-weighted trust score.

The percentage is a transparent heuristic, NOT a calibrated probability and
never an install/deny verdict. It combines scan coverage with observed findings.
"""
from __future__ import annotations

import json
from typing import Any

SOURCE_WEIGHTS = {
    "clamav": 14,
    "dependency": 11,
    "yara": 10,
    "semgrep": 9,
    "gitleaks": 6,
}
SOURCE_STATES = {
    "clamav": {"no_detection", "detection"},
    "dependency": {"no_known_vulnerabilities", "vulnerabilities_found", "no_manifests"},
    "yara": {"no_detection", "detection"},
    "semgrep": {"no_findings", "findings"},
    "gitleaks": {"no_findings", "secrets_found"},
}
ASSET_WEIGHT = 50
ASSET_CHECK_WEIGHTS = {"binary": 0.23, "android": 0.12, "clamav": 0.37, "yara": 0.18, "attestation": 0.10}


def _status(result: dict[str, Any] | None) -> str:
    if not isinstance(result, dict):
        return "missing"
    if result.get("available") is False:
        return "unavailable"
    return str(result.get("status", "scan_error"))


def _complete(result: dict[str, Any] | None, accepted: set[str]) -> bool:
    return _status(result) in accepted


def _append(
    findings: list[dict[str, Any]],
    *,
    engine: str,
    severity: str,
    penalty: int,
    description: str,
    evidence: Any = None,
    location: str = "source",
) -> None:
    findings.append({
        "engine": engine,
        "severity": severity,
        "penalty": penalty,
        "description": description[:400],
        "location": location[:300],
        "evidence": evidence,
    })


def _collect_findings(source: dict[str, Any], assets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    # ABI-specific APKs commonly contain the same Android code and therefore
    # repeat identical static-analysis indicators. Count each distinct
    # Android indicator once per app release, not once per architecture APK.
    seen_android_indicators: set[tuple[str, str, int, str]] = set()
    seen_binary_flags: set[str] = set()

    clam = source.get("clamav") or {}
    for hit in clam.get("detections") or []:
        _append(findings, engine="clamav", severity="critical", penalty=90,
                description="ClamAV malware signature matched in repository source",
                evidence=hit)
    if _status(clam) == "detection" and not clam.get("detections"):
        _append(findings, engine="clamav", severity="critical", penalty=90,
                description="ClamAV reported a malware detection in repository source")

    yara = source.get("yara") or {}
    yara_hits = yara.get("detections") or []
    for hit in yara_hits:
        sev = str(hit.get("severity", "medium")).lower()
        penalty = {"critical": 80, "high": 55, "medium": 25, "informational": 10, "low": 10}.get(sev, 20)
        _append(findings, engine="yara", severity=sev, penalty=penalty,
                description=f"YARA rule matched: {hit.get('rule', 'unknown rule')}",
                evidence=hit, location=str(hit.get("file", "source")))
    if _status(yara) == "detection" and not yara_hits:
        _append(findings, engine="yara", severity="medium", penalty=25,
                description="YARA reported a match but supplied no finding details")

    dep = source.get("dependency") or {}
    vulnerabilities = dep.get("vulnerabilities") or []
    for vuln in vulnerabilities:
        sev = str(vuln.get("severity", "medium")).lower()
        penalty = {"critical": 30, "high": 25, "medium": 12, "low": 6}.get(sev, 8)
        _append(findings, engine="osv-scanner", severity=sev, penalty=penalty,
                description=f"Known dependency vulnerability: {vuln.get('id', 'unknown')}",
                evidence=vuln, location=str(vuln.get("source", "dependency")))
    if _status(dep) == "vulnerabilities_found" and not vulnerabilities:
        _append(findings, engine="osv-scanner", severity="medium", penalty=12,
                description="OSV reported vulnerabilities but supplied no finding details")

    sem = source.get("semgrep") or {}
    semgrep_hits = sem.get("findings") or []
    for hit in semgrep_hits:
        sev = str(hit.get("severity", "info")).lower()
        penalty = {"error": 18, "critical": 18, "high": 15, "warning": 8, "medium": 8, "low": 3, "info": 2}.get(sev, 4)
        _append(findings, engine="semgrep", severity=sev, penalty=penalty,
                description=str(hit.get("message") or hit.get("rule") or "Static-analysis finding"),
                evidence=hit, location=str(hit.get("file", "source")))
    if _status(sem) == "findings" and not semgrep_hits:
        _append(findings, engine="semgrep", severity="low", penalty=3,
                description="Semgrep reported findings but supplied no finding details")

    leaks = source.get("gitleaks") or {}
    leak_hits = leaks.get("findings") or []
    for hit in leak_hits:
        _append(findings, engine="gitleaks", severity="high", penalty=20,
                description=f"Possible exposed secret: {hit.get('rule', 'secret pattern')}",
                evidence=hit, location=str(hit.get("file", "source")))
    if _status(leaks) == "secrets_found" and not leak_hits:
        _append(findings, engine="gitleaks", severity="high", penalty=20,
                description="Gitleaks reported a possible secret but supplied no finding details")

    for asset in assets:
        name = str(asset.get("name", "unnamed"))
        location = f"asset:{name}"
        ac = asset.get("clamav") or {}
        for hit in ac.get("detections") or []:
            _append(findings, engine="clamav", severity="critical", penalty=90,
                    description="ClamAV malware signature matched in release asset",
                    evidence=hit, location=location)
        if _status(ac) == "detection" and not ac.get("detections"):
            _append(findings, engine="clamav", severity="critical", penalty=90,
                    description="ClamAV reported a malware detection in release asset",
                    location=location)

        ay = asset.get("yara") or {}
        asset_yara_hits = ay.get("detections") or []
        for hit in asset_yara_hits:
            sev = str(hit.get("severity", "medium")).lower()
            penalty = {"critical": 80, "high": 55, "medium": 25, "informational": 10, "low": 10}.get(sev, 20)
            _append(findings, engine="yara", severity=sev, penalty=penalty,
                    description=f"YARA rule matched: {hit.get('rule', 'unknown rule')}",
                    evidence=hit, location=location)
        if _status(ay) == "detection" and not asset_yara_hits:
            _append(findings, engine="yara", severity="medium", penalty=25,
                    description="YARA reported a match but supplied no finding details",
                    location=location)

        binary = asset.get("binary") or {}
        flags = binary.get("flags") or []
        # Only explicitly security-relevant binary findings affect trust.
        # Unknown/future flags and structural metadata must not silently incur penalties.
        flag_penalties = {
            "apk_signature_invalid": (45, "high"),
            "apk_signer_changed": (30, "high"),
            "embedded_executables": (15, "medium"),
            "apk_signature_unverified": (4, "low"),
            "apk_previous_release_digest_mismatch": (25, "high"),
            "apk_previous_release_digest_unverifiable": (4, "low"),
            "apk_signer_baseline_mismatch": (30, "high"),
            "apk_signer_package_mismatch": (45, "high"),
            "apk_signer_not_enrolled": (4, "low"),
            "apk_signer_baseline_unavailable": (2, "low"),
            "suspicious_compression_ratio": (8, "low"),
        }
        for flag in flags:
            normalized = str(flag).lower()
            matched = next(
                ((key, value) for key, value in flag_penalties.items() if key in normalized),
                None,
            )
            if matched is None or normalized in seen_binary_flags:
                continue
            seen_binary_flags.add(normalized)
            key, (penalty, severity) = matched
            descriptions = {
                "apk_signer_baseline_mismatch": "APK signing certificate differs from the owner-maintained trusted signer baseline.",
                "apk_signer_package_mismatch": "APK package identity differs from the package bound to the trusted signer baseline.",
                "apk_signer_not_enrolled": "No owner-reviewed trusted signing certificate is enrolled for this app yet.",
                "apk_signer_baseline_unavailable": "Trusted APK signer baseline could not be read or validated.",
            }
            _append(
                findings, engine="binary-inspection", severity=severity, penalty=penalty,
                description=descriptions.get(key, f"Binary structure requires review: {key}"),
                location=location,
            )
        if binary.get("apk_signature") == "unsigned":
            _append(findings, engine="binary-inspection", severity="low", penalty=8,
                    description="APK has no recognized signing-certificate entry",
                    location=location)

        attestation = asset.get("attestation") or {}
        if _status(attestation) in {"subject_mismatch", "malformed_output"}:
            _append(findings, engine="artifact-attestation", severity="low", penalty=8,
                    description="Artifact provenance could not be cryptographically verified",
                    evidence={"status": _status(attestation), "reason": attestation.get("reason")},
                    location=location)

        android = binary.get("android_analysis") or {}
        for hit in android.get("findings") or []:
            penalty = int(hit.get("penalty", 4))
            # Informational capabilities (e.g. loading a native .so library)
            # remain visible in raw analysis but are not trust-score findings.
            if penalty <= 0:
                continue
            severity = str(hit.get("severity", "medium"))
            description = f"Android static-analysis indicator: {hit.get('category', 'unknown')}"
            evidence = hit.get("evidence")
            def canonical(value: Any) -> Any:
                if isinstance(value, dict):
                    return {str(k): canonical(v) for k, v in sorted(value.items(), key=lambda item: str(item[0]))}
                if isinstance(value, (list, tuple, set)):
                    items = [canonical(v) for v in value]
                    return sorted(items, key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
                return value

            fingerprint = (
                description,
                severity,
                penalty,
                json.dumps(canonical(evidence), sort_keys=True, separators=(",", ":"), ensure_ascii=False),
            )
            if fingerprint in seen_android_indicators:
                continue
            seen_android_indicators.add(fingerprint)
            _append(
                findings, engine="android-static-analysis",
                severity=severity,
                penalty=penalty,
                description=description,
                evidence=evidence, location=location,
            )

    return findings


def evaluate(
    *,
    source_scan: dict[str, Any] | None,
    scanned_assets: list[dict[str, Any]],
    had_release: bool,
    technical_error: str | None = None,
    skipped_assets: list[dict[str, Any]] | None = None,
    release_asset_count: int | None = None,
) -> dict[str, Any]:
    """Return trust_percent, coverage_percent, assessment_status and evidence."""
    source = source_scan or {}
    skipped = skipped_assets or []
    if not had_release:
        return {
            "trust_percent": 1,
            "coverage_percent": 0,
            "assessment_status": "NOT_SCANNED",
            "risk_level": "unknown",
            "findings": [],
            "warnings": ["No stable release was available to assess."],
            "coverage_gaps": ["stable_release_missing"],
        }

    source_covered = sum(
        weight for engine, weight in SOURCE_WEIGHTS.items()
        if _complete(source.get(engine), SOURCE_STATES[engine])
    )

    if release_asset_count is None:
        release_asset_count = len(scanned_assets) + len(skipped)
    asset_covered = 0.0
    if release_asset_count > 0:
        per_asset = ASSET_WEIGHT / release_asset_count
        for asset in scanned_assets:
            # If the bytes changed during scanning, none of the asset checks
            # can be relied upon even if individual tools returned a result.
            if asset.get("integrity_verified") is False:
                continue
            binary_ok = _status(asset.get("binary")) == "inspected"
            android_result = (asset.get("binary") or {}).get("android_analysis") or {}
            android_ok = _status(android_result) in {"inspected", "not_applicable"}
            clam_ok = _complete(asset.get("clamav"), {"no_detection", "detection"})
            yara_ok = _complete(asset.get("yara"), {"no_detection", "detection"})
            attestation_ok = _status(asset.get("attestation")) == "verified"
            if binary_ok:
                asset_covered += per_asset * ASSET_CHECK_WEIGHTS["binary"]
            if android_ok:
                asset_covered += per_asset * ASSET_CHECK_WEIGHTS["android"]
            if clam_ok:
                asset_covered += per_asset * ASSET_CHECK_WEIGHTS["clamav"]
            if yara_ok:
                asset_covered += per_asset * ASSET_CHECK_WEIGHTS["yara"]
            if attestation_ok:
                asset_covered += per_asset * ASSET_CHECK_WEIGHTS["attestation"]

    coverage = max(0.0, min(100.0, source_covered + asset_covered))
    findings = _collect_findings(source, scanned_assets)
    # Diminishing returns prevent dozens of duplicate findings from driving
    # the score below the useful floor; a single credible malware match is severe.
    raw_penalty = sum(int(item["penalty"]) for item in findings)
    # A pipeline-level exception is evidence that the assessment itself may
    # be unreliable, even when some individual engines returned clean output.
    if technical_error:
        raw_penalty += 30
    penalty = min(99, raw_penalty)
    trust = max(1, min(100, round(coverage * (100 - penalty) / 100)))

    gaps: list[str] = []
    for engine, accepted in SOURCE_STATES.items():
        if not _complete(source.get(engine), accepted):
            gaps.append(f"source:{engine}:{_status(source.get(engine))}")
    for asset in scanned_assets:
        name = str(asset.get("name", "unnamed"))
        if asset.get("integrity_verified") is False:
            gaps.append(f"asset:{name}:integrity_not_verified")
        if not _complete(asset.get("binary"), {"inspected"}):
            gaps.append(f"asset:{name}:binary_inspection")
        android_result = (asset.get("binary") or {}).get("android_analysis") or {}
        if not _complete(android_result, {"inspected", "not_applicable"}):
            gaps.append(f"asset:{name}:android_static_analysis:{_status(android_result)}")
        if not _complete(asset.get("clamav"), {"no_detection", "detection"}):
            gaps.append(f"asset:{name}:clamav")
        if not _complete(asset.get("yara"), {"no_detection", "detection"}):
            gaps.append(f"asset:{name}:yara")
        if _status(asset.get("attestation")) != "verified":
            gaps.append(f"asset:{name}:artifact_attestation:{_status(asset.get('attestation'))}")
    for item in skipped:
        gaps.append(f"asset:{item.get('name', 'unnamed')}:{item.get('reason', 'skipped')}")
    if release_asset_count == 0:
        gaps.append("release:no_downloadable_assets")
    if technical_error:
        gaps.append(f"technical_error:{technical_error[:200]}")

    if technical_error:
        assessment_status = "SCAN_ERROR"
    elif gaps or coverage < 99.999:
        # Even a small missing check is still an incomplete assessment.
        # Rounded coverage can display as 100 while a real gap exists.
        assessment_status = "INCOMPLETE"
    else:
        assessment_status = "ASSESSED"

    if any(f["severity"] == "critical" for f in findings):
        risk_level = "critical"
    elif any(f["severity"] in ("high", "error") for f in findings):
        risk_level = "high"
    elif any(f["severity"] == "medium" for f in findings):
        risk_level = "medium"
    elif findings:
        # Low-severity observations (such as an unenrolled signer baseline)
        # remain low; they must not be promoted to a medium threat label.
        risk_level = "low"
    elif coverage < 99.5:
        risk_level = "unknown"
    else:
        risk_level = "low"

    warnings = []
    if findings:
        warnings.append(f"{len(findings)} security finding(s) need user review.")
    if gaps:
        warnings.append(f"Assessment coverage is {round(coverage)}%; some checks did not complete.")
    if technical_error:
        warnings.append(f"Technical error: {technical_error[:250]}")

    return {
        "trust_percent": trust,
        "coverage_percent": round(coverage),
        "assessment_status": assessment_status,
        "risk_level": risk_level,
        "findings": findings[:500],
        "warnings": warnings,
        "coverage_gaps": list(dict.fromkeys(gaps)),
        "penalty_points": penalty,
    }


def v1_overall(overall: str, *, has_findings: bool = False) -> str:
    from . import models
    return models.v1_status(overall, has_findings=has_findings)
