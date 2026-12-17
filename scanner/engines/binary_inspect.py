"""Binary metadata inspection; downloaded artifacts are never executed."""
from __future__ import annotations

import re
import zipfile
from pathlib import Path
from typing import Any

from ..config import MAX_ARCHIVE_RATIO, MAX_ARCHIVE_TOTAL_BYTES
from ..util import now_iso, sha256_file
from .base import base_result, run_tool
from .android_static import analyze_apk

MAX_ZIP_ENTRIES = 12_000
EXECUTABLE_MAGICS = (b"MZ", b"\x7fELF")


def _file_type(path: Path) -> str:
    run = run_tool(["file", "-b", str(path)], timeout=60)
    if run["available"] and run["exit_code"] == 0:
        return (run["output"] or "").strip()[:300]
    return "unknown"


def _zip_inventory(path: Path) -> dict[str, Any]:
    inv: dict[str, Any] = {
        "is_zip": False, "entry_count": 0, "nested_archives": [],
        "embedded_executables": [], "embedded_executable_formats": {},
        "expected_platform_executables": [], "native_libraries": [], "declared_total_bytes": 0,
    }
    try:
        # ZipFile reads the central directory; it does not extract the archive.
        with zipfile.ZipFile(path) as archive:
            inv["is_zip"] = True
            infos = archive.infolist()
            inv["entry_count"] = len(infos)
            inv["nested_archives"] = [
                info.filename[:200] for info in infos
                if info.filename.lower().endswith(
                    (".zip", ".jar", ".apk", ".7z", ".rar", ".tar", ".gz", ".tgz")
                )
            ][:50]
            total = sum(max(0, info.file_size) for info in infos)
            inv["declared_total_bytes"] = total
            if len(infos) > MAX_ZIP_ENTRIES:
                inv["entry_limit_exceeded"] = True
            if total > MAX_ARCHIVE_TOTAL_BYTES:
                inv["expanded_size_limit_exceeded"] = True
            suspicious_ratios = [
                info.filename[:200] for info in infos
                if info.file_size > 0 and (
                    info.compress_size == 0
                    or info.file_size / max(1, info.compress_size) > MAX_ARCHIVE_RATIO
                )
            ]
            if suspicious_ratios:
                inv["high_compression_ratio_entries"] = suspicious_ratios[:50]

            for info in infos[:MAX_ZIP_ENTRIES]:
                if info.is_dir():
                    continue
                try:
                    with archive.open(info, "r") as handle:
                        head = handle.read(4)
                except (OSError, RuntimeError, zipfile.BadZipFile):
                    inv.setdefault("entry_read_errors", []).append(info.filename[:200])
                    continue
                if head.startswith(EXECUTABLE_MAGICS):
                    name = info.filename.replace("\\", "/")
                    # Android APKs routinely bundle ELF shared libraries under
                    # lib/<abi>/*.so. These are normal app dependencies, not payloads.
                    if (
                        head.startswith(b"\x7fELF")
                        and re.fullmatch(
                            r"lib/(?:arm64-v8a|armeabi-v7a|armeabi|x86|x86_64|mips|mips64|riscv64)/[^/]+\.so",
                            name,
                            re.IGNORECASE,
                        )
                    ):
                        inv["native_libraries"].append(name[:200])
                    else:
                        stored_name = name[:200]
                        inv["embedded_executables"].append(stored_name)
                        inv["embedded_executable_formats"][stored_name] = (
                            "PE" if head.startswith(b"MZ") else "ELF"
                        )
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, RuntimeError):
        inv["corrupt"] = True
    return inv


def _is_expected_platform_executable(asset_name: str, entry_name: str, executable_format: str | None) -> bool:
    """Do not treat normal binaries in explicitly platform-specific release bundles as payloads."""
    asset = asset_name.lower()
    entry = entry_name.lower().replace("\\\\", "/")
    is_windows_asset = "windows" in asset or bool(re.search(r"(?:^|[-_.])win(?:32|64|dows)?(?:[-_.]|$)", asset))
    is_linux_asset = "linux" in asset
    if is_windows_asset:
        return executable_format == "PE" and entry.endswith((".exe", ".dll", ".sys"))
    if is_linux_asset:
        return executable_format == "ELF"
    return False


def _parse_apksigner_signers(output: str) -> list[dict[str, str]]:
    signers: dict[str, dict[str, str]] = {}
    for line in (output or "").splitlines():
        match = re.search(r"Signer #(\d+) certificate SHA-256 digest:\s*([0-9a-fA-F:]+)", line)
        if match:
            digest = match.group(2).replace(":", "").lower()
            if len(digest) == 64:
                signers.setdefault(match.group(1), {})["certificate_sha256"] = digest
        dn_match = re.search(r"Signer #(\d+) certificate DN:\s*(.+)$", line)
        if dn_match:
            signers.setdefault(dn_match.group(1), {})["certificate_dn"] = dn_match.group(2).strip()[:300]
    return [
        {"signer_index": key, **value}
        for key, value in sorted(signers.items(), key=lambda item: int(item[0]))
    ]


def _verify_apk_signature(
    path: Path, has_v1_signature: bool
) -> tuple[str, str | None, list[dict[str, str]]]:
    run = run_tool(
        ["apksigner", "verify", "--verbose", "--print-certs", str(path)],
        timeout=120,
    )
    if not run["available"]:
        return (
            "present_unverified" if has_v1_signature else "unverified",
            "apksigner is not installed; cryptographic signature was not verified",
            [],
        )
    output = run.get("output") or ""
    signers = _parse_apksigner_signers(output)
    if run["exit_code"] == 0:
        return "verified", None, signers
    return "invalid", (output or "APK signature verification failed")[-1500:], signers


def inspect_signers(path: Path) -> dict[str, Any]:
    """Verify an earlier APK's signing certificates without running other engines."""
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            if "AndroidManifest.xml" not in names:
                return {"status": "not_apk", "signers": []}
            has_v1 = any(
                name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC"))
                for name in names
            )
        status, error, signers = _verify_apk_signature(path, has_v1)
        return {"status": status, "signers": signers, "error": error}
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError) as exc:
        return {"status": "scan_error", "signers": [], "error": f"{type(exc).__name__}: {exc}"[:300]}


def inspect(path: Path, *, pre_hash: str | None = None, asset_name: str | None = None) -> dict[str, Any]:
    """Inspect one downloaded asset using bounded metadata reads only."""
    result = base_result("binary-inspection")
    try:
        result["size_bytes"] = path.stat().st_size
        result["sha256"] = pre_hash or sha256_file(path)
        result["file_type"] = _file_type(path)
        result["scanned_at"] = now_iso()
        with path.open("rb") as handle:
            magic = handle.read(4)
        result["is_zip_container"] = magic[:2] == b"PK"
        result["zip_inventory"] = None
        result["apk_signature"] = None
        result["apk_signers"] = []
        result["android_analysis"] = {"status": "not_applicable", "available": True, "findings": []}
        result["flags"] = []

        if result["is_zip_container"]:
            inv = _zip_inventory(path)
            result["zip_inventory"] = inv
            if inv.get("corrupt"):
                result.update({"available": True, "status": "corrupt_archive"})
                return result
            with zipfile.ZipFile(path) as archive:
                names = archive.namelist()
            is_apk = "AndroidManifest.xml" in names
            if not is_apk and inv.get("embedded_executables"):
                expected = []
                unexpected = []
                label = asset_name or path.name
                formats = inv.get("embedded_executable_formats") or {}
                for entry_name in inv["embedded_executables"]:
                    if _is_expected_platform_executable(label, entry_name, formats.get(entry_name)):
                        expected.append(entry_name)
                    else:
                        unexpected.append(entry_name)
                inv["expected_platform_executables"] = expected
                inv["embedded_executables"] = unexpected
            if is_apk:
                has_v1 = any(
                    n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))
                    for n in names
                )
                signature, error, signers = _verify_apk_signature(path, has_v1)
                result["apk_signature"] = signature
                result["apk_signers"] = signers
                result["android_analysis"] = analyze_apk(path)
                if error:
                    result["apk_signature_error"] = error
                if signature == "invalid":
                    result["flags"].append("apk_signature_invalid")
                elif signature in ("unverified", "present_unverified"):
                    result["flags"].append("apk_signature_unverified")

            if inv.get("embedded_executables"):
                result["flags"].append("embedded_executables")
            if inv.get("entry_limit_exceeded") or inv.get("expanded_size_limit_exceeded"):
                result["flags"].append("archive_inspection_limit_exceeded")
            if inv.get("high_compression_ratio_entries"):
                result["flags"].append("suspicious_compression_ratio")
            if inv.get("entry_read_errors"):
                result["flags"].append("archive_entry_read_errors")

        result["available"] = True
        if result.get("zip_inventory") and (
            result["zip_inventory"].get("entry_limit_exceeded")
            or result["zip_inventory"].get("expanded_size_limit_exceeded")
            or result["zip_inventory"].get("entry_read_errors")
        ):
            result["status"] = "scan_error"
            result["error"] = "Archive inspection reached a safety limit or could not read every entry."
        else:
            result["status"] = "inspected"
        return result
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError) as exc:
        result.update({
            "available": True,
            "status": "scan_error",
            "error": f"{type(exc).__name__}: {exc}"[:500],
        })
        return result
