"""CLI entry point: scan catalog and publish evidence-weighted trust scores."""
from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import REPORT_SCHEMA_VERSION, SCANNER_NAME, SCANNER_VERSION
from .attestation import MAX_ATTESTATIONS_PER_CHECK
from .cache import ResultCache
from .config import (
    API_CALL_BUDGET_PER_APP, MAX_ATTESTATION_CHECKS_PER_APP,
    MAX_PARALLEL_APPS, AppConfig, ScannerPaths,
)
from .engines import base
from .false_positives import FalsePositiveRegistry
from .github_client import GitHubClient, RateLimitError
from .models import APP_STATUSES
from .pipeline import scan_app
from .risk_engine import v1_overall
from .util import atomic_write_json, now_iso


def build_report_payload(results: list[dict], policy: dict) -> dict:
    return {
        "schemaVersion": REPORT_SCHEMA_VERSION,
        "scanner": SCANNER_NAME,
        "scannerVersion": SCANNER_VERSION,
        "generatedAt": policy.pop("_generated_at"),
        "policy": policy,
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="idol-security-scanner")
    parser.add_argument("--catalog", default="apps.json")
    parser.add_argument("--output", default="security-results.json")
    parser.add_argument("--cache-dir", default="security-cache")
    parser.add_argument("--max-asset-mb", type=int, default=700)
    parser.add_argument("--max-source-mb", type=int, default=300)
    args = parser.parse_args(argv)

    catalog_path = Path(args.catalog)
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    apps = catalog.get("apps", [])
    paths = ScannerPaths(catalog=catalog_path, output=Path(args.output), cache_dir=Path(args.cache_dir))
    config = AppConfig(
        max_asset_bytes=args.max_asset_mb * 1024 * 1024,
        max_source_bytes=args.max_source_mb * 1024 * 1024,
    )
    cache = ResultCache(paths.cache_dir)
    fp_registry = FalsePositiveRegistry(paths.false_positives)

    engine_versions = {
        "clamav": base.tool_version(["clamscan", "--version"], "clamav"),
        "yara-python": base.tool_version(
            ["python3", "-c", "import yara; print(getattr(yara, '__version__', 'unknown'))"],
            "yara-python",
        ),
        "semgrep": base.tool_version(["semgrep", "--version"], "semgrep"),
        "gitleaks": base.tool_version(["gitleaks", "version"], "gitleaks"),
        "osv-scanner": base.tool_version(["osv-scanner", "--version"], "osv-scanner"),
        "apksigner": base.tool_version(["apksigner", "version"], "apksigner"),
        "androguard": base.tool_version(["python3", "-c", "import androguard; print(getattr(androguard, '__version__', 'installed'))"], "androguard"),
    }

    policy = {
        "_generated_at": now_iso(),
        "engines": engine_versions,
        "source_engine_weights": {
            "clamav": 14, "dependency": 11, "yara": 10, "semgrep": 9, "gitleaks": 6
        },
        "release_asset_weight": 50,
        "release_asset_check_weights": {
            "binary_inspection": 23, "android_static_analysis": 12,
            "clamav": 37, "yara": 18, "artifact_attestation": 10,
        },
        "apiCallBudgetPerApp": API_CALL_BUDGET_PER_APP,
        "maxAttestationChecksPerApp": MAX_ATTESTATION_CHECKS_PER_APP,
        "maxAttestationsPerCheck": MAX_ATTESTATIONS_PER_CHECK,
        "trust_model": "evidence-weighted-heuristic-v1",
        "trust_score_formula": "round(coverage_percent * (100 - capped_finding_penalty) / 100), minimum 1",
        "trust_score_is_probability": False,
        "installDecision": "user_choice",
        "downloadsAreExecuted": False,
        "maxAssetMB": args.max_asset_mb,
        "maxSourceMB": args.max_source_mb,
        "parallelApps": MAX_PARALLEL_APPS,
        "meaning": (
            "trust_percent is a heuristic based on scan coverage and findings, not a probability "
            "or a guarantee. A low score is still reported; incomplete checks reduce coverage. "
            "The scanner never decides whether the user may install an app."
        ),
        "assessment_statuses": list(APP_STATUSES),
    }

    results: list[dict] = []
    rate_limit_hits = 0
    with ThreadPoolExecutor(max_workers=MAX_PARALLEL_APPS) as pool:
        futures = [
            pool.submit(
                scan_app, app,
                GitHubClient(token=os.environ.get("GITHUB_TOKEN")),
                config, paths.rules_dir, cache, fp_registry,
            )
            for app in apps
        ]
        for app, future in zip(apps, futures):
            try:
                result = future.result()
                results.append(result)
                print(
                    f"[done] {app.get('name', app.get('id'))}: "
                    f"{result.get('trust_percent', 1)}% trust / "
                    f"{result.get('assessment_coverage_percent', 0)}% coverage",
                    flush=True,
                )
            except RateLimitError as exc:
                rate_limit_hits += 1
                results.append({
                    "id": str(app.get("id") or app.get("name") or "unknown"),
                    "name": app.get("name"),
                    "github_repository": app.get("github"),
                    "overall_status": "NOT_SCANNED",
                    "trust_percent": 1,
                    "assessment_coverage_percent": 0,
                    "trust_model": policy["trust_model"],
                    "status": v1_overall("NOT_SCANNED"),
                    "scan_timestamp": policy["_generated_at"],
                    "warnings": [f"GitHub rate limit reached; not scanned this run: {exc}"],
                })
            except Exception as exc:
                results.append({
                    "id": str(app.get("id") or app.get("name") or "unknown"),
                    "name": app.get("name"),
                    "overall_status": "SCAN_ERROR",
                    "trust_percent": 1,
                    "assessment_coverage_percent": 0,
                    "trust_model": policy["trust_model"],
                    "status": v1_overall("SCAN_ERROR"),
                    "scan_timestamp": policy["_generated_at"],
                    "scan_errors": [str(exc)[:500]],
                })

    payload = build_report_payload(results, policy)
    trust_values = [int(r.get("trust_percent", 1)) for r in results]
    coverage_values = [int(r.get("assessment_coverage_percent", 0)) for r in results]
    payload["summary"] = {
        "total": len(results),
        "by_status": {
            status: sum(1 for result in results if result.get("overall_status") == status)
            for status in APP_STATUSES
        },
        "average_trust_percent": round(statistics.mean(trust_values), 1) if trust_values else 0,
        "average_coverage_percent": round(statistics.mean(coverage_values), 1) if coverage_values else 0,
        "cache_hits": sum(1 for result in results if result.get("from_cache")),
        "rate_limit_hits": rate_limit_hits,
    }
    atomic_write_json(paths.output, payload)
    print(f"Report written to {paths.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
