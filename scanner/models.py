"""Neutral assessment states and backward-compatible display aliases."""
from __future__ import annotations

# These describe the assessment process, not a verdict about whether to install.
APP_STATUSES = ("ASSESSED", "INCOMPLETE", "NOT_SCANNED", "SCAN_ERROR")

# The legacy app consumes these strings. In particular, never emit "dangerous":
# the scanner reports evidence and a score; installation remains the user's choice.
V1_ALIASES = {
    "ASSESSED": "no_detection",
    "INCOMPLETE": "incomplete",
    "NOT_SCANNED": "not_scanned",
    "SCAN_ERROR": "scan_error",
}

ASSET_STATUSES = (
    "no_detection",
    "malware_detected",       # finding label only; does not block installation
    "suspicious_content",
    "not_scanned_size_limit",
    "not_scanned_unsupported_format",
    "download_or_scan_error",
    "scan_error",
)

ASSESSED = "ASSESSED"
INCOMPLETE = "INCOMPLETE"
NOT_SCANNED = "NOT_SCANNED"
SCAN_ERROR = "SCAN_ERROR"

ENGINE_CLAMAV = "clamav"
ENGINE_YARA = "yara"
ENGINE_SEMGREP = "semgrep"
ENGINE_GITLEAKS = "gitleaks"
ENGINE_OSV = "osv-scanner"
ENGINE_BINARY = "binary-inspection"


def v1_status(overall: str, *, has_findings: bool = False) -> str:
    if overall == ASSESSED and has_findings:
        return "warning"
    return V1_ALIASES.get(overall, "scan_error")
