"""Per-application scanning pipeline. Downloaded files are never executed."""
from __future__ import annotations

import fnmatch
import tempfile
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from . import SCANNER_VERSION, models
from .cache import ResultCache, cache_key
from .config import AppConfig
from .engines import binary_inspect, clamav, gitleaks, osv, semgrep, yara
from .extractor import UnsafeArchive, extract_zip_source, find_source_root
from .false_positives import FalsePositiveRegistry
from .github_client import GitHubClient, GitHubError
from .risk_engine import evaluate
from .util import now_iso, safe_filename, sha256_bytes, sha256_file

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
        "detections": [],
        "vulnerabilities": [],
        "warnings": [],
        "scan_errors": [],
        "coverage_gaps": [],
        "skipped_files": [],
        "trust_findings": [],
        "execution_statistics": {
            "api_calls": 0, "downloaded_bytes": 0, "duration_note": "single-run"
        },
    }

    try:
        from .github_client import repo_ref
        repo = repo_ref(entry["github_repository"])
        releases = client.api_json(f"/repos/{repo}/releases?per_page=20")
        stable = next((r for r in releases if not r.get("draft") and not r.get("prerelease")), None)
        if not stable:
            entry["warnings"].append("No stable release was available to assess.")
            return _finalize(entry)
        tag = str(stable.get("tag_name", ""))
        entry["release_version"] = tag
        entry["release_date"] = stable.get("published_at")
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
    except GitHubError as exc:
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
    key = cache_key(
        tag, tag_commit_sha or "", entry["github_repository"], str(stable.get("id", "")),
        str(stable.get("target_commitish", "")), *asset_fingerprints,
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

    try:
        with tempfile.TemporaryDirectory(prefix="idol-scan-v2-") as tmp:
            root = Path(tmp)
            _scan_sources(entry, repo, tag, root, client, config, rules_dir)
            _scan_assets(entry, stable, root, client, config, rules_dir, fp_registry)
    except (UnsafeArchive, GitHubError) as exc:
        entry["scan_errors"].append(str(exc)[:500])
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


def _scan_sources(
    entry: dict[str, Any], repo: str, tag: str, root: Path,
    client: GitHubClient, config: AppConfig, rules_dir: Path,
) -> None:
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


def _scan_assets(
    entry: dict[str, Any], stable: dict[str, Any], root: Path,
    client: GitHubClient, config: AppConfig, rules_dir: Path,
    fp_registry: FalsePositiveRegistry,
) -> None:
    release_assets = stable.get("assets", []) or []
    # Documentation, checksums and artwork are not installable artifacts and
    # should not dilute the assessment coverage of the actual packages.
    relevant_assets = [a for a in release_assets if not _is_auxiliary_asset(a)]
    assets = [a for a in relevant_assets if not _skip(a, config)]

    def scan_one(asset: dict[str, Any]) -> dict[str, Any]:
        name = str(asset.get("name") or "asset")
        size = int(asset.get("size") or 0)
        item: dict[str, Any] = {"name": name, "declared_size": size}
        if size > config.max_asset_bytes:
            item.update({"status": "not_scanned_size_limit", "sha256": None})
            return item
        try:
            data = client.download(asset.get("browser_download_url", ""), config.max_asset_bytes)
            item["size"] = len(data)
            item["sha256"] = sha256_bytes(data)
            asset_id = str(asset.get("id") or item["sha256"][:12])
            path = root / "assets" / f"{asset_id}-{safe_filename(name)}"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

            # Run independent scanners even if binary inspection reports a
            # malformed archive; one failed engine must not suppress evidence
            # from the other engines.
            try:
                item["binary"] = binary_inspect.inspect(path, pre_hash=item["sha256"])
            except Exception as exc:
                item["binary"] = {"status": "scan_error", "error": str(exc)[:300]}
            item["clamav"] = clamav.scan(path)
            item["yara"] = yara.scan(path, rules_dir)

            post_hash = sha256_file(path)
            item["sha256_after_scan"] = post_hash
            item["integrity_verified"] = post_hash == item["sha256"]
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
                or (item["binary"].get("android_analysis") or {}).get("findings")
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

    with ThreadPoolExecutor(max_workers=2) as pool:
        entry["scanned_assets"].extend(pool.map(scan_one, assets))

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
