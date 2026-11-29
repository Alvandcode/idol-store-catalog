"""Extract a trustworthy Android application ID from scanned release APKs."""
from __future__ import annotations

import re
from typing import Any

_PACKAGE_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:[.][A-Za-z][A-Za-z0-9_]*)+$")


def identify_package(
    release_assets: list[dict[str, Any]],
    scanned_assets: list[dict[str, Any]],
    release_tag: str,
) -> dict[str, Any]:
    """Accept an ID only when every APK asset was scanned intact and agrees."""
    apk_assets = [
        asset for asset in release_assets
        if str(asset.get("name") or "").lower().endswith(".apk")
    ]
    base = {
        "status": "not_found",
        "package_name": None,
        "source": "release_apk_android_manifest",
        "release_tag": release_tag,
        "assets": [],
    }
    if not apk_assets:
        return base

    scanned_by_name = {
        str(item.get("name") or "").casefold(): item for item in scanned_assets
    }
    identities: list[tuple[str, str, str | None]] = []
    unresolved: list[str] = []
    for asset in apk_assets:
        name = str(asset.get("name") or "")
        item = scanned_by_name.get(name.casefold())
        if not item or item.get("integrity_verified") is not True:
            unresolved.append(name)
            continue
        android = (item.get("binary") or {}).get("android_analysis") or {}
        manifest = android.get("manifest") or {}
        package_name = str(manifest.get("package_name") or "").strip()
        if android.get("status") != "inspected" or not _PACKAGE_NAME_RE.fullmatch(package_name):
            unresolved.append(name)
            continue
        identities.append((package_name, name, item.get("sha256")))

    if unresolved:
        return {
            **base,
            "status": "incomplete",
            "assets": [name for _, name, _ in identities] + unresolved,
        }

    names = sorted({package for package, _, _ in identities})
    evidence = [
        {"name": name, "sha256": digest}
        for _, name, digest in identities
    ]
    if len(names) != 1:
        return {
            **base,
            "status": "conflict",
            "candidates": names,
            "assets": evidence,
        }
    return {
        **base,
        "status": "verified",
        "package_name": names[0],
        "assets": evidence,
    }
