"""Release-fingerprint result cache. Incomplete assessments are always retried."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from . import SCANNER_VERSION
from .config import CACHE_POLICY_KEY
from .util import atomic_write_json


def cache_key(*fingerprints: str) -> str:
    """Build a stable key from release identity and asset metadata fingerprints."""
    digest = hashlib.sha256()
    digest.update(CACHE_POLICY_KEY.encode())
    for value in sorted(fingerprints):
        digest.update(value.encode())
        digest.update(b"\\0")
    return digest.hexdigest()


class ResultCache:
    def __init__(self, root: Path):
        self.root = root

    def _path(self, app_id: str, key: str) -> Path:
        return self.root / app_id.replace(".", "_").replace("/", "_")[:80] / (key[:32] + ".json")

    def load(self, app_id: str, key: str) -> dict[str, Any] | None:
        try:
            entry = json.loads(self._path(app_id, key).read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return None
        if not isinstance(entry, dict):
            return None
        if entry.get("scanner_version") != SCANNER_VERSION:
            return None
        if entry.get("policy_key") != CACHE_POLICY_KEY:
            return None
        # A partial run must be retried: a transient tool/network failure
        # should not freeze a low-confidence result in the cache.
        if entry.get("overall_status") in ("SCAN_ERROR", "INCOMPLETE", "NOT_SCANNED"):
            return None
        if "trust_percent" not in entry or "assessment_coverage_percent" not in entry:
            return None
        return entry

    def store(self, app_id: str, key: str, payload: dict[str, Any]) -> None:
        entry = dict(payload)
        entry["cache_key"] = key
        entry["scanner_version"] = SCANNER_VERSION
        entry["policy_key"] = CACHE_POLICY_KEY
        atomic_write_json(self._path(app_id, key), entry)
