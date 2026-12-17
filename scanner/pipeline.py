"""Per-application scanning pipeline. Downloaded files are never executed."""
from __future__ import annotations

import fnmatch
import tempfile
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from . import SCANNER_VERSION, models
from .attestation import verify_attestation
from .cache import ResultCache, cache_key
from .config import AppConfig, MAX_ATTESTATION_CHECKS_PER_APP, MAX_PARALLEL_ASSETS
from .engines import binary_inspect, clamav, gitleaks, osv, semgrep, yara
from .extractor import UnsafeArchive, extract_zip_source, find_source_root
from .false_positives import FalsePositiveRegistry
from .github_client import GitHubClient, GitHubError, RateLimitError
from .risk_engine import evaluate
from .trusted_apk_signers import evaluate_trusted_apk_signer
from .util import now_iso, safe_filename, sha256_bytes, sha256_file
from .package_identity import identify_package, identify_source_package

_ASSET_SCAN_EXTS = (
    ".apk", ".aab", ".exe", ".zip", ".msi", ".jar", ".dex", ".so",
    ".aar", ".7z", ".tar", ".gz", ".tgz", ".bin", ".ipa", ".whl",
    ".dmg", ".pkg", ".deb", ".rpm", ".appimage", ".xz", ".bz2", ".zst", ".iso",
)
_AUXILIARY_ASSET_EXTS = (
    ".txt", ".md", ".markdown", ".sha256", ".sha512", ".sha256sum",
    ".md5", ".sha1", ".sig", ".asc", ".json", ".xml", ".yaml", ".yml",
    ".pdf", ".csv", ".png", ".jpg", ".jpeg", ".webp", ".svg", ".gif",
)


def scan_app(
    app: dict[str, Any],
    client: GitHubClient,
    config: AppConfig,
    rules_dir: Path,
    cache: ResultCache,
    fp_registry: FalsePositiveRegistry,
) -> dict[str, Any]:
    app_id = str(app.get("id") or app.get("name") or "unknown")
    entry: dict[str, Any] = {
        "id": app_id,
        "name": app.get("name"),
        "github_repository": str(app.get("github") or ""),
        "scan_timestamp": now_iso(),
        "scanner_version": SCANNER_VERSION,
        "trust_model": "evidence-weighted-heuristic-v1",
        "trust_percent": 1,
        "assessment_coverage_percent": 0,
        "from_cache": False,
        "release_version": None,
        "release_date": None,
        "overall_status": models.NOT_SCANNED,
        "status": models.v1_status(models.NOT_SCANNED),
        "risk_level": "unknown",
        "source_scan": None,
        "scanned_assets": [],
        "package_identity": {"status": "not_found", "package_name": None, "source": "release_apk_android_manifest", "release_tag": None, "assets": []},
        "detections": [],
        "vulnerabilities": [],
        "warnings": [],
        "scan_errors": [],
        "coverage_gaps": [],
        "skipped_files": [],
        "trust_findings": [],
        "release_history": {"status": "not_checked", "comparisons": []},
        "execution_statistics": {
            "api_calls": 0, "downloaded_bytes": 0, "duration_note": "single-run"
        },
    }

    try:
        from .github_client import repo_ref
        repo = repo_ref(entry["github_repository"])
        releases = client.api_json(f"/repos/{repo}/releases?per_page=20")
        stable_releases = [r for r in releases if not r.get("draft") and not r.get("prerelease")]
        stable = stable_releases[0] if stable_releases else None
        previous_stable = stable_releases[1] if len(stable_releases) > 1 else None
        if not stable:
            entry["warnings"].append("No stable release was available to assess.")
            return _finalize(entry)
        tag = str(stable.get("tag_name", ""))
        entry["release_version"] = tag
        entry["release_date"] = stable.get("published_at")
        entry["release_provenance"] = {
            "release_id": stable.get("id"),
            "tag_name": tag,
            "target_commitish": stable.get("target_commitish"),
            "created_at": stable.get("created_at"),
            "published_at": stable.get("published_at"),
            "html_url": stable.get("html_url"),
            "tag_commit_sha": None,
            "tag_commit_status": "pending",
        }
    except RateLimitError:
        raise
    except GitHubError as exc:
        entry["overall_status"] = models.SCAN_ERROR
        entry["scan_errors"].append(str(exc)[:500])
        return _finalize(entry)

    # Resolve the mutable tag to its immutable commit SHA before considering
    # a cache hit. If resolution fails, scanning still proceeds but cache is bypassed.
    tag_commit_sha = None
    try:
        tag_commit = client.api_json(
            f"/repos/{repo}/commits/{urllib.parse.quote(tag, safe='')}"
        )
        tag_commit_sha = tag_commit.get("sha") if isinstance(tag_commit, dict) else None
        entry["release_provenance"]["tag_commit_sha"] = tag_commit_sha
        entry["release_provenance"]["tag_commit_status"] = (
            "resolved" if tag_commit_sha else "unresolved"
        )
    except RateLimitError:
        raise
    except GitHubError as exc:
        entry["release_provenance"]["tag_commit_status"] = "unresolved"
        entry["warnings"].append(
            f"Could not resolve release tag to a commit SHA; cache bypassed: {str(exc)[:180]}"
        )

    release_assets = stable.get("assets", []) or []
    asset_fingerprints = []
    for asset in release_assets:
        asset_fingerprints.extend([
            str(asset.get("id", "")), str(asset.get("name", "")),
            str(asset.get("size", "")), str(asset.get("updated_at", "")),
            str(asset.get("digest", "")), str(asset.get("browser_download_url", "")),
        ])
    history_fingerprints = []
    if previous_stable:
        history_fingerprints.extend([
            "previous-release", str(previous_stable.get("id", "")),
            str(previous_stable.get("tag_name", "")),
        ])
        for asset in (previous_stable.get("assets", []) or []):
            history_fingerprints.extend([
                str(asset.get("id", "")), str(asset.get("name", "")),
                str(asset.get("size", "")), str(asset.get("updated_at", "")),
                str(asset.get("digest", "")), str(asset.get("browser_download_url", "")),
            ])
    key = cache_key(
        tag, tag_commit_sha or "", entry["github_repository"], str(stable.get("id", "")),
        str(stable.get("target_commitish", "")), *asset_fingerprints, *history_fingerprints,
    )
    cached = cache.load(app_id, key) if tag_commit_sha else None
    if cached and cached.get("release_version") == tag and "trust_percent" in cached:
        entry.update({
            k: cached[k] for k in cached
            if k not in ("from_cache", "cache_key", "scanner_version", "policy_key")
        })
        entry["from_cache"] = True
        entry["scan_timestamp"] = now_iso()
        entry.setdefault("trust_model", "evidence-weighted-heuristic-v1")
        entry["execution_statistics"]["cache_hit"] = True
        return _finalize(entry)

    source_root: Path | None = None
    try:
        with tempfile.TemporaryDirectory(prefix="idol-scan-v2-") as tmp:
            root = Path(tmp)
            # A rejected or unavailable source archive must not prevent
            # independent release APK/assets from being inspected.
            try:
                source_root = _scan_sources(entry, repo, tag, root, client, config, rules_dir)
            except RateLimitError:
                raise
            except Exception as exc:
                reason = f"{type(exc).__name__}: {exc}"[:500]
                engine_names = ("clamav", "dependency", "yara", "semgrep", "gitleaks")
                entry["source_scan"] = {
                    "status": "scan_error",
                    "error": reason,
                    **{
                        name: {
                            "engine": name,
                            "available": False,
                            "status": "scan_error",
                            "error": reason,
                        }
                        for name in engine_names
                    },
                }
                entry["warnings"].append(
                    "Source archive analysis could not complete; release assets will still be scanned: "
                    + reason
                )
            _scan_assets(entry, stable, repo, tag, root, client, config, rules_dir, fp_registry)
            if entry["package_identity"].get("status") in ("not_found", "incomplete"):
                source_identity = identify_source_package(source_root, tag)
                if source_identity.get("status") in ("verified_source", "conflict"):
                    entry["package_identity"] = source_identity

            # Compare APK signers with the owner-reviewed baseline. This is
            # advisory evidence only and never blocks download or installation.
            package_name = entry["package_identity"].get("package_name")
            for asset in entry.get("scanned_assets", []):
                if not str(asset.get("name") or "").lower().endswith(".apk"):
                    continue
                binary = asset.setdefault("binary", {})
                if not isinstance(binary, dict):
                    binary = {}
                    asset["binary"] = binary
                baseline = evaluate_trusted_apk_signer(
                    repo=repo, package_name=package_name, binary=binary,
                )
                binary["trusted_signer"] = baseline
                flag = {
                    "mismatch": "apk_signer_baseline_mismatch",
                    "package_mismatch": "apk_signer_package_mismatch",
                    "not_enrolled": "apk_signer_not_enrolled",
                    "policy_error": "apk_signer_baseline_unavailable",
                    "policy_missing": "apk_signer_baseline_unavailable",
                }.get(baseline.get("status"))
                if flag:
                    binary.setdefault("flags", []).append(flag)

            _compare_previous_signers(entry, previous_stable, root, client, config)
    except RateLimitError:
        raise
    except Exception as exc:
        entry["scan_errors"].append(f"unexpected: {type(exc).__name__}: {exc}"[:500])

    entry["execution_statistics"]["api_calls"] = client.calls
    release_asset_count = sum(1 for asset in release_assets if not _is_auxiliary_asset(asset))
    assessment = evaluate(
        source_scan=entry["source_scan"] or {},
        scanned_assets=entry["scanned_assets"],
        had_release=True,
        technical_error="; ".join(entry["scan_errors"]) if entry["scan_errors"] else None,
        skipped_assets=entry["skipped_files"],
        release_asset_count=release_asset_count,
    )
    entry["trust_percent"] = assessment["trust_percent"]
    entry["assessment_coverage_percent"] = assessment["coverage_percent"]
    entry["overall_status"] = assessment["assessment_status"]
    entry["risk_level"] = assessment["risk_level"]
    entry["trust_findings"] = assessment["findings"]
    entry["coverage_gaps"] = assessment["coverage_gaps"]
    entry["warnings"].extend(assessment["warnings"])
    entry["status"] = models.v1_status(
        entry["overall_status"], has_findings=bool(entry["trust_findings"])
    )

    src = entry["source_scan"] or {}
    for engine_name in ("clamav", "yara"):
        entry["detections"].extend((src.get(engine_name) or {}).get("detections", []))
    entry["vulnerabilities"].extend(
        (src.get("dependency") or {}).get("vulnerabilities", [])
    )
    for asset in entry["scanned_assets"]:
        for engine_name in ("clamav", "yara"):
            entry["detections"].extend((asset.get(engine_name) or {}).get("detections", []))

    # Only complete assessments are cacheable. Partial results are recomputed
    # on the next run so transient failures cannot persist indefinitely.
    if entry["overall_status"] == models.ASSESSED and tag_commit_sha:
        store = {k: entry[k] for k in entry if k != "from_cache"}
        cache.store(app_id, key, store)
    return _finalize(entry)



def _compare_previous_signers(
    entry: dict[str, Any],
    previous_release: dict[str, Any] | None,
    root: Path,
    client: GitHubClient,
    config: AppConfig,
) -> None:
    """Compare APK signing-certificate fingerprints with the prior stable release."""
    if not previous_release:
        entry["release_history"] = {"status": "no_previous_release", "comparisons": []}
        return

    previous_version = str(previous_release.get("tag_name") or "unknown")
    previous_assets = {
        str(asset.get("name") or "").lower(): asset
        for asset in (previous_release.get("assets", []) or [])
        if str(asset.get("name") or "").lower().endswith(".apk")
    }
    comparisons = []
    for current in entry.get("scanned_assets", []):
        name = str(current.get("name") or "unnamed")
        binary = current.get("binary") or {}
        if binary.get("apk_signature") is None:
            continue
        comparison: dict[str, Any] = {
            "asset": name,
            "previous_release_version": previous_version,
            "status": "no_matching_previous_asset",
            "signer_changed": None,
        }
        previous_asset = previous_assets.get(name.lower())
        if not previous_asset:
            comparisons.append(comparison)
            continue
        if int(previous_asset.get("size") or 0) > config.max_asset_bytes:
            comparison["status"] = "previous_asset_size_limit"
            comparisons.append(comparison)
            continue
        try:
            data = client.download(
                str(previous_asset.get("browser_download_url") or ""),
                config.max_asset_bytes,
            )
            previous_digest = sha256_bytes(data)
            declared_digest = str(previous_asset.get("digest") or "").strip().lower()
            if declared_digest:
                expected = declared_digest.split(":", 1)[1] if declared_digest.startswith("sha256:") else ""
                valid = len(expected) == 64 and all(ch in "0123456789abcdef" for ch in expected)
                if not valid or expected != previous_digest:
                    comparison["status"] = (
                        "previous_digest_mismatch" if valid else "previous_digest_unverifiable"
                    )
                    comparison["previous_asset_sha256"] = previous_digest
                    comparison["declared_previous_digest"] = declared_digest[:100]
                    binary.setdefault("flags", []).append(
                        "apk_previous_release_digest_mismatch"
                        if valid else "apk_previous_release_digest_unverifiable"
                    )
                    if current.get("status") not in ("malware_detected", "download_or_scan_error"):
                        current["status"] = "suspicious_content"
                    comparisons.append(comparison)
                    continue
                comparison["previous_digest_status"] = "verified"
            else:
                comparison["previous_digest_status"] = "not_provided"
            comparison["previous_asset_sha256"] = previous_digest
            previous_path = root / "previous-release" / safe_filename(name)
            previous_path.parent.mkdir(parents=True, exist_ok=True)
            previous_path.write_bytes(data)
            previous_signing = binary_inspect.inspect_signers(previous_path)
            current_signers = binary.get("apk_signers") or []
            previous_signers = previous_signing.get("signers") or []
            if (
                binary.get("apk_signature") != "verified"
                or previous_signing.get("status") != "verified"
                or not current_signers
                or not previous_signers
            ):
                comparison["status"] = "signer_unverified"
            else:
                current_digests = sorted({
                    str(item.get("certificate_sha256") or "").lower()
                    for item in current_signers if item.get("certificate_sha256")
                })
                previous_digests = sorted({
                    str(item.get("certificate_sha256") or "").lower()
                    for item in previous_signers if item.get("certificate_sha256")
                })
                if not current_digests or not previous_digests:
                    comparison["status"] = "signer_fingerprint_missing"
                else:
                    changed = current_digests != previous_digests
                    comparison.update({
                        "status": "signer_changed" if changed else "unchanged",
                        "signer_changed": changed,
                        "current_certificate_sha256": current_digests,
                        "previous_certificate_sha256": previous_digests,
                    })
                    if changed:
                        binary.setdefault("flags", []).append("apk_signer_changed")
                        if current.get("status") not in ("malware_detected", "download_or_scan_error"):
                            current["status"] = "suspicious_content"
            binary["signer_history"] = comparison
        except (GitHubError, OSError, ValueError) as exc:
            comparison["status"] = "comparison_error"
            comparison["error"] = str(exc)[:300]
        comparisons.append(comparison)

    entry["release_history"] = {
        "status": "compared" if comparisons else "no_apk_assets",
        "previous_release_version": previous_version,
        "comparisons": comparisons,
    }
    if any(item["status"] not in ("unchanged", "signer_changed") for item in comparisons):
        entry["warnings"].append(
            "One or more APK signing-history comparisons could not be completed or matched."
        )


def _scan_sources(
    entry: dict[str, Any], repo: str, tag: str, root: Path,
    client: GitHubClient, config: AppConfig, rules_dir: Path,
) -> Path:
    archive_url = f"https://codeload.github.com/{repo}/legacy.zip/refs/tags/{tag}"
    try:
        archive = client.download(archive_url, config.max_source_bytes)
    except GitHubError:
        archive = client.download(
            f"https://api.github.com/repos/{repo}/zipball/{tag}", config.max_source_bytes
        )
    entry["source_scan"] = {
        "sha256_source_archive": sha256_bytes(archive),
        "archive_bytes": len(archive),
    }
    source_dir = find_source_root(
        extract_zip_source(archive, root / "source", max_files=config.max_source_files)
    )
    entry["source_scan"]["clamav"] = clamav.scan(source_dir)
    entry["source_scan"]["dependency"] = osv.scan(source_dir)
    entry["source_scan"]["yara"] = yara.scan(source_dir, rules_dir)
    entry["source_scan"]["semgrep"] = semgrep.scan(source_dir, rules_dir)
    entry["source_scan"]["gitleaks"] = gitleaks.scan(source_dir)
    return source_dir


def _scan_assets(
    entry: dict[str, Any], stable: dict[str, Any], repo: str, tag: str, root: Path,
    client: GitHubClient, config: AppConfig, rules_dir: Path,
    fp_registry: FalsePositiveRegistry,
) -> None:
    release_assets = stable.get("assets", []) or []
    # Documentation, checksums and artwork are not installable artifacts and
    # should not dilute the assessment coverage of the actual packages.
    relevant_assets = [a for a in release_assets if not _is_auxiliary_asset(a)]
    assets = [a for a in relevant_assets if not _skip(a, config)]

    def scan_one(indexed_asset: tuple[int, dict[str, Any]]) -> dict[str, Any]:
        index, asset = indexed_asset
        name = str(asset.get("name") or "asset")
        size = int(asset.get("size") or 0)
        item: dict[str, Any] = {
            "name": name,
            "declared_size": size,
            "release_asset_id": asset.get("id"),
            "release_asset_content_type": asset.get("content_type"),
            "release_asset_created_at": asset.get("created_at"),
            "release_asset_updated_at": asset.get("updated_at"),
            "release_asset_digest": asset.get("digest"),
            "release_digest_status": "not_provided",
        }
        if size > config.max_asset_bytes:
            item.update({"status": "not_scanned_size_limit", "sha256": None})
            return item
        try:
            data = client.download(asset.get("browser_download_url", ""), config.max_asset_bytes)
            item["size"] = len(data)
            item["sha256"] = sha256_bytes(data)
            declared_digest = str(asset.get("digest") or "").strip().lower()
            if declared_digest:
                if declared_digest.startswith("sha256:") and len(declared_digest) == 71:
                    expected_digest = declared_digest.split(":", 1)[1]
                    if all(char in "0123456789abcdef" for char in expected_digest):
                        item["release_digest_status"] = (
                            "verified" if expected_digest == item["sha256"] else "mismatch"
                        )
                    else:
                        item["release_digest_status"] = "invalid_format"
                else:
                    item["release_digest_status"] = "unsupported_format"
            asset_id = str(asset.get("id") or item["sha256"][:12])
            path = root / "assets" / f"{asset_id}-{safe_filename(name)}"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            if index < MAX_ATTESTATION_CHECKS_PER_APP:
                item["attestation"] = verify_attestation(
                    path, repo=repo, source_ref=f"refs/tags/{tag}"
                )
            else:
                item["attestation"] = {
                    "status": "budget_exhausted",
                    "reason": (
                        f"Per-app attestation verification limit reached "
                        f"({MAX_ATTESTATION_CHECKS_PER_APP})"
                    ),
                }

            # Run independent scanners even if binary inspection reports a
            # malformed archive; one failed engine must not suppress evidence
            # from the other engines.
            try:
                item["binary"] = binary_inspect.inspect(path, pre_hash=item["sha256"], asset_name=name)
            except Exception as exc:
                item["binary"] = {"status": "scan_error", "error": str(exc)[:300]}
            item["clamav"] = clamav.scan(path)
            item["yara"] = yara.scan(path, rules_dir)

            post_hash = sha256_file(path)
            item["sha256_after_scan"] = post_hash
            item["integrity_verified"] = (
                post_hash == item["sha256"]
                and item["release_digest_status"] in ("verified", "not_provided")
            )
            review = fp_registry.lookup(item["sha256"])
            if review:
                item["manual_review"] = review

            if not item["integrity_verified"]:
                item["status"] = "download_or_scan_error"
                item["error"] = "file changed during scanning"
            elif item["clamav"].get("status") == "detection" or any(
                str(hit.get("severity", "")).lower() == "critical"
                for hit in item["yara"].get("detections", [])
            ):
                item["status"] = "malware_detected"
            elif (
                item["yara"].get("status") == "detection"
                or item["yara"].get("detections")
                or (item["binary"].get("flags") or [])
                or item["binary"].get("apk_signature") == "unsigned"
                or any(
                    int(hit.get("penalty", 0)) > 0
                    for hit in (item["binary"].get("android_analysis") or {}).get("findings", [])
                )
            ):
                item["status"] = "suspicious_content"
            elif (
                item["binary"].get("status") != "inspected"
                or (item["binary"].get("android_analysis") or {}).get("status") not in ("inspected", "not_applicable")
                or item["clamav"].get("status") not in ("no_detection", "detection")
                or item["yara"].get("status") not in ("no_detection", "detection")
            ):
                item["status"] = "scan_error"
            else:
                item["status"] = "no_detection"
            return item
        except GitHubError as exc:
            item.update({
                "status": "download_or_scan_error",
                "error": str(exc)[:400],
                "sha256": None,
            })
            return item
        except Exception as exc:
            item.update({
                "status": "scan_error",
                "error": f"{type(exc).__name__}: {exc}"[:400],
                "sha256": None,
            })
            return item

    with ThreadPoolExecutor(max_workers=MAX_PARALLEL_ASSETS) as pool:
        entry["scanned_assets"].extend(pool.map(scan_one, enumerate(assets)))

    # The Android package ID is derived only from intact APKs whose binary
    # manifest analysis completed. All APK variants in a release must agree.
    entry["package_identity"] = identify_package(
        release_assets, entry["scanned_assets"], tag
    )

    for asset in relevant_assets:
        if _skip(asset, config):
            name = str(asset.get("name") or "unnamed")
            supported = name.lower().endswith(_ASSET_SCAN_EXTS)
            reason = "configured_skip_glob" if supported else "unsupported_file_type"
            entry["skipped_files"].append({"name": name, "reason": reason})


def _is_auxiliary_asset(asset: dict[str, Any]) -> bool:
    name = str(asset.get("name") or "").lower()
    return name.endswith(_AUXILIARY_ASSET_EXTS)


def _skip(asset: dict[str, Any], config: AppConfig) -> bool:
    name = str(asset.get("name") or "")
    if not name.lower().endswith(_ASSET_SCAN_EXTS):
        return True
    return any(fnmatch.fnmatch(name, pattern) for pattern in config.skip_asset_globs)


def _finalize(entry: dict[str, Any]) -> dict[str, Any]:
    entry.setdefault("trust_percent", 1)
    entry.setdefault("assessment_coverage_percent", 0)
    entry.setdefault("status", models.v1_status(entry.get("overall_status", models.SCAN_ERROR)))
    return entry
