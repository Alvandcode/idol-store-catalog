"""Extract a trustworthy Android application ID from scanned release APKs."""
from __future__ import annotations

import re
from pathlib import Path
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

def identify_source_package(source_root: Path | None, release_tag: str) -> dict[str, Any]:
    """Fallback to a unique literal applicationId/namespace in Android app Gradle modules."""
    base = {
        "status": "not_found",
        "package_name": None,
        "source": "source_gradle_application_id",
        "release_tag": release_tag,
        "assets": [],
    }
    if source_root is None or not source_root.is_dir():
        return base

    app_ids: set[str] = set()
    namespaces: set[str] = set()
    modules: list[str] = []
    suffix_modules: list[str] = []
    visited = 0
    for gradle_file in source_root.rglob("build.gradle*"):
        if not gradle_file.is_file() or gradle_file.name not in ("build.gradle", "build.gradle.kts"):
            continue
        visited += 1
        if visited > 20000:
            return {**base, "status": "incomplete", "reason": "gradle_file_limit_exceeded"}
        try:
            if gradle_file.stat().st_size > 1024 * 1024:
                continue
            content = gradle_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        is_app_module = (
            "com.android.application" in content
            or bool(re.search(r"\\bapplicationId\\s*(?:=\\s*)?[\\\"']",
                              content))
        )
        if not is_app_module:
            continue
        rel_path = str(gradle_file.relative_to(source_root))[:300]
        modules.append(rel_path)
        if re.search(r"\\bapplicationIdSuffix\\b", content):
            suffix_modules.append(rel_path)
        app_ids.update(re.findall(
            r"\\bapplicationId\\s*(?:=\\s*)?[\\\"']([A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z][A-Za-z0-9_]*)+)[\\\"']",
            content,
        ))
        namespaces.update(re.findall(
            r"\\bnamespace\\s*(?:=\\s*)?[\\\"']([A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z][A-Za-z0-9_]*)+)[\\\"']",
            content,
        ))

    if suffix_modules:
        return {**base, "status": "incomplete", "reason": "application_id_suffix_present",
                "modules": suffix_modules[:20]}
    candidates = app_ids if app_ids else namespaces
    if len(candidates) == 1:
        return {**base, "status": "verified_source", "package_name": next(iter(candidates)),
                "modules": modules[:20]}
    if len(candidates) > 1:
        return {**base, "status": "conflict", "candidates": sorted(candidates)[:20],
                "modules": modules[:20]}
    return base
