"""Security Risk Engine — independent, documented, testable.

Aggregates per-engine results into exactly one of the public statuses.
SAFE is possible only when every required engine completed and every
published release asset was covered by the required asset scanners.
"""
from __future__ import annotations

from typing import Any

from . import models

CRITICAL_YARA = "critical"

SOURCE_ENGINE_STATES = {
    "clamav": {"no_detection", "detection"},
    "dependency": {"no_known_vulnerabilities", "vulnerabilities_found", "no_manifests"},
    "yara": {"no_detection", "detection"},
    "semgrep": {"no_findings", "findings"},
    "gitleaks": {"no_findings", "secrets_found"},
}
ASSET_CLAMAV_STATES = {"no_detection", "detection"}


def _engine_status(scan: dict[str, Any] | None) -> str:
    if not scan:
        return "missing"
    return str(scan.get("status", "scan_error"))


def _required_missing(
    source: dict[str, Any],
    assets_scanned: list[dict[str, Any]],
) -> list[str]:
    missing: list[str] = []
    for engine, accepted in SOURCE_ENGINE_STATES.items():
        if _engine_status(source.get(engine)) not in accepted:
            missing.append(f"source:{engine}")

    for asset in assets_scanned:
        name = asset.get("name", "unnamed")
        if _engine_status(asset.get("clamav")) not in ASSET_CLAMAV_STATES:
            missing.append(f"asset:{name}:clamav")
        binary = asset.get("binary") or {}
        if binary.get("status") != "inspected":
            missing.append(f"asset:{name}:binary-inspection")
    return missing


def evaluate(
    *,
    source_scan: dict[str, Any],
    scanned_assets: list[dict[str, Any]],
    had_release: bool,
    technical_error: str | None = None,
    skipped_assets: list[dict[str, Any]] | None = None,
    release_asset_count: int | None = None,
) -> tuple[str, str, list[str], list[str]]:
    """Return (overall_status, risk_level, blocking_evidence, warnings).

    A missing/failed required engine, skipped release asset, or release with
    no downloadable assets is INCOMPLETE — never SAFE.
    """
    warnings: list[str] = []
    blocking: list[str] = []

    if technical_error:
        return models.SCAN_ERROR, "unknown", [], [f"scan failed: {technical_error[:300]}"]

    if not had_release:
        return models.NOT_SCANNED, "unknown", [], ["no stable release found"]

    # 1) DANGEROUS — ClamAV detection on sources or any asset.
    if _engine_status(source_scan.get("clamav")) == "detection":
        return models.DANGEROUS, "critical", ["clamav detected malware in repository sources"], []
    for asset in scanned_assets:
        if _engine_status(asset.get("clamav")) == "detection":
            return models.DANGEROUS, "critical", [f"clamav detected malware in asset {asset.get('name')}"], []

    # 2) DANGEROUS — critical YARA evidence.
    for yara_hit in _all_yara(source_scan, scanned_assets):
        if str(yara_hit.get("severity", "")).lower() == CRITICAL_YARA:
            return models.DANGEROUS, "critical", [f"yara critical rule {yara_hit.get('rule')}"], []

    # 3) INCOMPLETE — missing required engines or incomplete asset coverage.
    missing = _required_missing(source_scan, scanned_assets)
    for asset in scanned_assets:
        st = asset.get("status", "")
        if st in (
            "not_scanned_size_limit",
            "not_scanned_unsupported_format",
            "download_or_scan_error",
            "scan_error",
        ):
            missing.append(f"asset:{asset.get('name')}:{st}")
        if (asset.get("binary") or {}).get("status") == "corrupt_archive":
            missing.append(f"asset:{asset.get('name')}:corrupt")

    for skipped in skipped_assets or []:
        missing.append(
            f"asset:{skipped.get('name', 'unnamed')}:"
            f"{skipped.get('reason', 'not_scanned')}"
        )

    if release_asset_count == 0:
        missing.append("release:no_downloadable_assets")

    if missing:
        # Keep evidence deterministic and avoid duplicate messages.
        return models.INCOMPLETE, "unknown", [], list(dict.fromkeys(missing))

    # 4) WARNING — vulnerabilities and review findings.
    osv = source_scan.get("dependency") or {}
    vulns = osv.get("vulnerabilities") or []
    if vulns:
        warnings.append(f"{len(vulns)} known dependency vulnerabilities (OSV)")

    yara_all = _all_yara(source_scan, scanned_assets)
    if yara_all:
        warnings.append(f"{len(yara_all)} YARA rule matches requiring review")

    semgrep = source_scan.get("semgrep") or {}
    sg = semgrep.get("findings") or []
    if sg:
        warnings.append(f"{len(sg)} static analysis findings (semgrep)")

    gitleaks = source_scan.get("gitleaks") or {}
    secrets = gitleaks.get("findings") or []
    if secrets:
        warnings.append(f"{len(secrets)} possible exposed secrets (gitleaks)")

    for asset in scanned_assets:
        binary = asset.get("binary") or {}
        flags = binary.get("flags") or []
        if flags:
            warnings.append(f"asset {asset.get('name')}: {', '.join(flags)}")
        if asset.get("status") == "suspicious_content":
            warnings.append(f"asset {asset.get('name')}: suspicious content needs review")

    if warnings:
        critical = any(str(v.get("severity", "")).lower() == "high" for v in vulns) or any(
            str(y.get("severity", "")).lower() == "high" for y in yara_all
        )
        return models.WARNING, ("high" if critical else "medium"), [], warnings

    return models.SAFE, "low", [], warnings


def _all_yara(source_scan: dict[str, Any], assets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    yara_src = source_scan.get("yara")
    if yara_src:
        hits.extend(yara_src.get("detections") or [])
    for asset in assets:
        ay = asset.get("yara")
        if ay:
            hits.extend(ay.get("detections") or [])
    return hits


def v1_overall(overall: str) -> str:
    return models.v1_status(overall)
