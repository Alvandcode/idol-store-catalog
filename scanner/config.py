"""Runtime configuration and hard resource limits."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

MAX_PARALLEL_APPS = 3
MAX_PARALLEL_ASSETS = 2
MAX_ARCHIVE_DEPTH = 3
MAX_ARCHIVE_RATIO = 200
MAX_ARCHIVE_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
MAX_ASSET_BYTES = 700 * 1024 * 1024
MAX_SOURCE_BYTES = 300 * 1024 * 1024
DOWNLOAD_TIMEOUT_SECONDS = 120
TOOL_TIMEOUT_SECONDS = 45 * 60
MAX_REDIRECTS = 3
API_CALL_BUDGET_PER_APP = 60
MAX_ATTESTATION_CHECKS_PER_APP = 20
HTTP_RETRIES = 2
# Bump this whenever scoring, coverage, or scanner requirements change.
CACHE_POLICY_KEY = "idol-trust-score-policy-10"


@dataclass
class AppConfig:
    """Limits applied to a single application scan."""
    max_asset_bytes: int = MAX_ASSET_BYTES
    max_source_bytes: int = MAX_SOURCE_BYTES
    max_source_files: int = 20000
    skip_asset_globs: tuple = ()


@dataclass
class ScannerPaths:
    catalog: Path
    output: Path
    cache_dir: Path
    rules_dir: Path = field(default=Path(__file__).parent / "rules")
    false_positives: Path = field(default=Path(__file__).parent.parent / "scanner-config" / "false-positives.json")


def load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
