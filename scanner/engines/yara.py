"""YARA engine with explicit per-file coverage and bounded file inventory."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from ..util import now_iso
from .base import base_result

try:
    import yara as _yara
except ImportError:  # pragma: no cover
    _yara = None

MAX_SCAN_FILE_BYTES = 100 * 1024 * 1024
MAX_FILES = 30000
SEVERITY_MAP = {
    "critical": "critical", "high": "high", "medium": "medium",
    "low": "informational", "informational": "informational",
}
_RULES_CACHE: dict[str, Any] = {}


def _load_ruleset(rules_dir: Path) -> Any | None:
    key = str(rules_dir.resolve())
    if key in _RULES_CACHE:
        return _RULES_CACHE[key]
    if _yara is None:
        return None
    rule_files = {p.stem: str(p) for p in sorted(rules_dir.glob("**/*.yar"))}
    if not rule_files:
        return None
    try:
        ruleset = _yara.compile(filepaths=rule_files)
    except _yara.Error as exc:
        raise RuntimeError(f"YARA rule compilation failed: {exc}") from exc
    _RULES_CACHE[key] = ruleset
    return ruleset


def _iter_files(root: Path) -> tuple[list[Path], int]:
    files: list[Path] = []
    skipped = 0
    if root.is_symlink():
        return files, 1
    if root.is_file():
        try:
            if root.stat().st_size > MAX_SCAN_FILE_BYTES:
                return files, 1
            return [root], 0
        except OSError:
            return files, 1
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        dirnames[:] = [d for d in dirnames if not (base / d).is_symlink()]
        for name in filenames:
            path = base / name
            try:
                if path.is_symlink() or path.stat().st_size > MAX_SCAN_FILE_BYTES:
                    skipped += 1
                    continue
            except OSError:
                skipped += 1
                continue
            if len(files) >= MAX_FILES:
                skipped += 1
                continue
            files.append(path)
    return files, skipped


def _match_file(ruleset: Any, path: Path) -> tuple[list[dict[str, str]], str | None]:
    findings = []
    try:
        matches = ruleset.match(str(path), timeout=120)
    except Exception as exc:
        # yara-python exposes timeout and matching errors through version-
        # specific exception classes; none may be converted into a clean scan.
        label = "timeout" if "timeout" in type(exc).__name__.lower() else "match error"
        return [], f"YARA {label} for {path.name}: {exc}"
    for match in matches:
        meta = match.meta or {}
        severity = str(meta.get("severity", "medium")).lower()
        findings.append({
            "tool": "yara",
            "rule": match.rule,
            "severity": SEVERITY_MAP.get(severity, "medium"),
            "file": str(path)[:300],
            "description": str(meta.get("description", ""))[:300],
        })
    return findings, None


def scan(path: Path, rules_dir: Path) -> dict[str, Any]:
    result = base_result("yara")
    if _yara is None:
        result.update({"status": "scanner_unavailable", "error": "yara-python not installed"})
        return result
    result["version"] = getattr(_yara, "__version__", "unknown")
    try:
        ruleset = _load_ruleset(rules_dir)
    except RuntimeError as exc:
        result.update({"status": "scan_error", "error": str(exc)[:500]})
        return result
    if ruleset is None:
        result.update({"status": "scanner_unavailable", "error": "no YARA rule files found"})
        return result

    result["available"] = True
    result["scanned_at"] = now_iso()
    files, skipped = _iter_files(path)
    detections: list[dict[str, str]] = []
    errors: list[str] = []
    for file_path in files:
        found, error = _match_file(ruleset, file_path)
        detections.extend(found)
        if error:
            errors.append(error)
    result["files_scanned"] = len(files)
    result["files_skipped"] = skipped
    result["detections"] = detections[:500]
    if skipped or errors:
        result["status"] = "scan_error"
        result["error"] = "; ".join(errors[:20])[:2000] or f"{skipped} file(s) skipped by YARA limits"
    else:
        result["status"] = "detection" if detections else "no_detection"
    return result
