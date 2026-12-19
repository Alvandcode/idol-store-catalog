"""Bounded static analysis for Android APK manifests and DEX string indicators.

The APK is parsed as data only. No APK code, component, or extracted file is executed.
"""
from __future__ import annotations

import re
import zipfile
from pathlib import Path
from typing import Any

MAX_ANDROID_APK_ENTRIES = 12_000
MAX_DEX_FILES = 32
MAX_DEX_BYTES = 64 * 1024 * 1024
MAX_STRINGS = 250_000
MAX_REPORTED_INDICATORS = 100
MAX_REPORTED_DOMAINS = 100

SENSITIVE_PERMISSIONS = {
    "READ_SMS": ("high", 8), "RECEIVE_SMS": ("high", 8),
    "RECEIVE_MMS": ("high", 8), "SEND_SMS": ("high", 8),
    "WRITE_SMS": ("high", 8), "READ_CALL_LOG": ("high", 8),
    "WRITE_CALL_LOG": ("high", 8), "READ_CONTACTS": ("medium", 4),
    "WRITE_CONTACTS": ("medium", 4), "RECORD_AUDIO": ("high", 7),
    "CAMERA": ("medium", 4), "ACCESS_FINE_LOCATION": ("high", 6),
    "ACCESS_BACKGROUND_LOCATION": ("high", 7), "READ_PHONE_STATE": ("medium", 4),
    "READ_PHONE_NUMBERS": ("medium", 4), "REQUEST_INSTALL_PACKAGES": ("high", 8),
    "SYSTEM_ALERT_WINDOW": ("high", 7), "QUERY_ALL_PACKAGES": ("medium", 4),
    "MANAGE_EXTERNAL_STORAGE": ("high", 7), "READ_EXTERNAL_STORAGE": ("low", 2),
    "WRITE_EXTERNAL_STORAGE": ("medium", 3), "RECEIVE_BOOT_COMPLETED": ("low", 2),
    "BIND_ACCESSIBILITY_SERVICE": ("high", 8),
}
INDICATOR_PATTERNS = {
    "dynamic_code_loading": (
        r"\bDexClassLoader\b", r"\bInMemoryDexClassLoader\b",
        r"\bPathClassLoader\b", r"\bBaseDexClassLoader\b", r"\bloadDex\b",
    ),
    "native_code_loading": (r"\bSystem\.loadLibrary\b", r"\bSystem\.load\s*\(",),
    "process_execution": (r"\bRuntime\.getRuntime\b", r"\bProcessBuilder\b", r"\bexec\s*\(",),
    "sms_access": (r"\bSmsManager\b", r"\bTelephony\.Sms\b",),
    "accessibility_api": (r"\bAccessibilityService\b", r"\bAccessibilityNodeInfo\b",),
    "device_identifier_access": (r"\bgetImei\b", r"\bgetDeviceId\b", r"\bgetSerial\b",),
    "clipboard_access": (r"\bClipboardManager\b", r"\bgetPrimaryClip\b",),
    "webview_javascript": (r"\bsetJavaScriptEnabled\b", r"\baddJavascriptInterface\b",),
}
URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,}", re.I)
DOMAIN_RE = re.compile(r"(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|app|dev|info|biz|co|me|ru|cn|ir|uk|de|fr|nl|xyz|top|site|online|cloud)(?![\w.-])", re.I)
IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _manifest_data(apk: Any) -> dict[str, Any]:
    root = apk.get_android_manifest_xml()
    if root is None:
        raise ValueError("AndroidManifest.xml could not be decoded")
    permissions = sorted({str(p) for p in (apk.get_permissions() or [])})
    sensitive = []
    for permission in permissions:
        short = permission.rsplit(".", 1)[-1]
        if short in SENSITIVE_PERMISSIONS:
            severity, penalty = SENSITIVE_PERMISSIONS[short]
            sensitive.append({"permission": permission, "severity": severity, "penalty": penalty})

    components = []
    for kind, getter in (
        ("activity", apk.get_activities), ("service", apk.get_services),
        ("receiver", apk.get_receivers), ("provider", apk.get_providers),
    ):
        nodes = list(root.iter(kind))
        for name in (getter() or []):
            node = next((item for item in nodes if item.get(f"{ANDROID_NS}name") == name), None)
            exported = None if node is None else node.get(f"{ANDROID_NS}exported")
            permission = None if node is None else node.get(f"{ANDROID_NS}permission")
            components.append({
                "type": kind, "name": str(name)[:250],
                "exported": exported == "true" if exported is not None else None,
                "permission_protected": bool(permission),
            })

    app_node = root.find(".//application")
    app_flags = {}
    if app_node is not None:
        for key in ("debuggable", "allowBackup", "usesCleartextTraffic"):
            value = app_node.get(f"{ANDROID_NS}{key}")
            if value is not None:
                app_flags[key] = value.lower() == "true"

    return {
        "package_name": str(apk.get_package() or "")[:200],
        "version_name": str(apk.get_androidversion_name() or "")[:100],
        "version_code": str(apk.get_androidversion_code() or "")[:50],
        "permissions": permissions[:300],
        "sensitive_permissions": sensitive[:100],
        "components": components[:200],
        "application_flags": app_flags,
        "exported_unprotected_components": [
            c["name"] for c in components
            if c["exported"] is True and not c["permission_protected"]
        ][:100],
    }


def _dex_indicators(apk: Any) -> dict[str, Any]:
    from androguard.core.dex import DEX

    # Androguard may return a generator here. Consume it incrementally so
    # len() is never called on a generator and resource limits are enforced
    # before retaining or parsing an unbounded number of DEX blobs.
    dex_blobs: list[bytes] = []
    total = 0
    for blob in (apk.get_all_dex() or ()):
        if len(dex_blobs) >= MAX_DEX_FILES:
            raise ValueError(f"DEX file count exceeds limit ({MAX_DEX_FILES})")
        blob_size = len(blob)
        total += blob_size
        if total > MAX_DEX_BYTES:
            raise ValueError(f"DEX expanded bytes exceed limit ({MAX_DEX_BYTES})")
        dex_blobs.append(blob)

    strings: list[str] = []
    truncated = False
    for blob in dex_blobs:
        dex = DEX(blob)
        for value in dex.get_strings():
            if len(strings) >= MAX_STRINGS:
                truncated = True
                break
            strings.append(str(value)[:2000])
        if truncated:
            break

    joined = "\n".join(strings)
    indicators = []
    for category, patterns in INDICATOR_PATTERNS.items():
        matches = []
        for pattern in patterns:
            if re.search(pattern, joined, re.I):
                matches.append(pattern.replace(r"\b", "").replace(r"\s*", ""))
        if matches:
            indicators.append({"category": category, "matched_patterns": matches[:8]})

    urls = sorted(set(URL_RE.findall(joined)))[:MAX_REPORTED_DOMAINS]
    domains = sorted(set(DOMAIN_RE.findall(joined)))[:MAX_REPORTED_DOMAINS]
    ips = sorted({
        candidate for candidate in IP_RE.findall(joined)
        if all(0 <= int(part) <= 255 for part in candidate.split("."))
    })[:MAX_REPORTED_DOMAINS]
    return {
        "dex_file_count": len(dex_blobs),
        "dex_bytes": total,
        "string_count": min(len(strings), MAX_STRINGS),
        "indicators": indicators[:MAX_REPORTED_INDICATORS],
        "urls": urls,
        "domains": domains,
        "ip_addresses": ips,
        "truncated": truncated,
    }


def analyze_apk(path: Path) -> dict[str, Any]:
    """Analyze manifest and DEX metadata with bounded resource use."""
    result: dict[str, Any] = {
        "status": "scan_error",
        "available": True,
        "manifest": None,
        "dex": None,
        "findings": [],
        "limitations": [],
    }
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            if "AndroidManifest.xml" not in names:
                return {"status": "not_applicable", "available": True,
                        "manifest": None, "dex": None, "findings": [], "limitations": []}
            if len(names) > MAX_ANDROID_APK_ENTRIES:
                raise ValueError("APK entry count exceeds Android analysis limit")
            manifest_size = archive.getinfo("AndroidManifest.xml").file_size
            if manifest_size > 2 * 1024 * 1024:
                raise ValueError("Android manifest exceeds 2 MiB limit")
            dex_infos = [info for info in archive.infolist()
                         if re.fullmatch(r"classes(?:[0-9]+)?\.dex", Path(info.filename).name)]
            if len(dex_infos) > MAX_DEX_FILES:
                raise ValueError(f"DEX file count exceeds limit ({MAX_DEX_FILES})")
            if sum(info.file_size for info in dex_infos) > MAX_DEX_BYTES:
                raise ValueError(f"DEX expanded bytes exceed limit ({MAX_DEX_BYTES})")

        try:
            from androguard.core.apk import APK
        except ImportError:
            return {
                "status": "unavailable", "available": False,
                "manifest": None, "dex": None, "findings": [],
                "limitations": ["androguard is not installed; manifest and DEX analysis skipped"],
            }

        apk = APK(str(path))
        if not apk.is_valid_APK():
            raise ValueError("Androguard rejected APK structure")
        manifest = _manifest_data(apk)
        dex = _dex_indicators(apk)
        findings = []

        # A sensitive Android permission is a capability declaration, not
        # proof of abuse. Keep individual permissions in the manifest report,
        # but score only combinations that create a materially stronger signal.
        permission_names = {
            item["permission"].rsplit(".", 1)[-1].upper()
            for item in manifest["sensitive_permissions"]
        }
        permission_combos = (
            ({"READ_SMS", "SEND_SMS"}, 18, "SMS read + send capability"),
            ({"SEND_SMS", "READ_CONTACTS"}, 16, "SMS sending with contact access"),
            ({"RECORD_AUDIO", "ACCESS_FINE_LOCATION"}, 12, "audio capture with precise location"),
            ({"READ_CONTACTS", "READ_CALL_LOG"}, 10, "contacts and call-history access"),
        )
        for required, penalty, description in permission_combos:
            if required <= permission_names:
                findings.append({
                    "category": "sensitive_permission_combination",
                    "severity": "medium" if penalty < 15 else "high",
                    "penalty": penalty,
                    "evidence": {
                        "permissions": sorted(required),
                        "reason": description,
                    },
                })
        flags = manifest["application_flags"]
        if flags.get("debuggable") is True:
            findings.append({"category": "debuggable_application", "severity": "medium", "penalty": 8, "evidence": "android:debuggable=true"})
        if flags.get("usesCleartextTraffic") is True:
            findings.append({"category": "cleartext_traffic_allowed", "severity": "medium", "penalty": 5, "evidence": "android:usesCleartextTraffic=true"})
        if manifest["exported_unprotected_components"]:
            findings.append({
                "category": "exported_unprotected_components",
                "severity": "medium", "penalty": min(12, 3 * len(manifest["exported_unprotected_components"])),
                "evidence": manifest["exported_unprotected_components"][:20],
            })
        for item in dex["indicators"]:
            category = item["category"]
            severity, penalty = {
                "dynamic_code_loading": ("high", 12),
                "process_execution": ("high", 10),
                "sms_access": ("high", 8),
                "accessibility_api": ("medium", 5),
                "device_identifier_access": ("medium", 5),
                "clipboard_access": ("low", 3),
                "webview_javascript": ("low", 2),
                # Native libraries are routine in VPN, media, crypto and game apps.
                "native_code_loading": ("informational", 0),
            }.get(category, ("low", 2))
            findings.append({
                "category": category, "severity": severity,
                "penalty": penalty, "evidence": item["matched_patterns"],
            })

        result.update({
            "status": "inspected", "manifest": manifest, "dex": dex,
            "findings": findings[:200],
        })
        if dex["truncated"]:
            result["limitations"].append("DEX string extraction reached configured limit")
        return result
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"[:500]
        return result
