"""Automated, non-executing publisher intake for public GitHub Android projects.

The publisher's source is treated as untrusted data: this module only reads GitHub
metadata/archives and inspects APK bytes. It never imports, builds, or executes
publisher-controlled code.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .config import MAX_ASSET_BYTES, MAX_SOURCE_BYTES
from .engines.binary_inspect import inspect as inspect_binary
from .extractor import UnsafeArchive, extract_zip_source, find_source_root
from .github_client import GitHubClient, GitHubError, repo_ref
from .package_identity import identify_source_package

MANIFEST_NAME = "idol-store.json"
SUPPORTED_LICENSES = {
    "MIT", "Apache-2.0", "GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later",
    "BSD-2-Clause", "BSD-3-Clause", "ISC", "MPL-2.0", "LGPL-3.0",
    "LGPL-3.0-only", "LGPL-3.0-or-later", "AGPL-3.0", "AGPL-3.0-only",
    "AGPL-3.0-or-later", "Unlicense",
}
PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$")
SPDX_RE = re.compile(r"^[A-Za-z0-9.+-]{2,80}$")
REQUIRED_FIELDS = {
    "name": "نام برنامه",
    "developer": "نام ناشر",
    "category": "دسته‌بندی",
    "description": "توضیحات",
    "package_name": "شناسه پکیج اندروید",
    "license_spdx": "شناسه SPDX مجوز",
    "icon_url": "لینک آیکون",
    "website": "وب‌سایت رسمی",
    "privacy_policy_url": "سیاست حریم خصوصی",
}


class IntakeError(RuntimeError):
    pass


def parse_github_repository(value: str) -> str:
    """Accept only a canonical public github.com repository URL or owner/name."""
    raw = str(value or "").strip()
    if not raw:
        raise IntakeError("لینک مخزن وارد نشده است.")
    try:
        if "://" in raw:
            parsed = urllib.parse.urlsplit(raw)
            if parsed.scheme != "https" or (parsed.hostname or "").lower() != "github.com":
                raise IntakeError("فقط لینک HTTPS از دامنه github.com پذیرفته می‌شود.")
            if parsed.username or parsed.password or parsed.port not in (None, 443):
                raise IntakeError("ساختار لینک مخزن معتبر نیست.")
            parts = [p for p in parsed.path.split("/") if p]
            if len(parts) < 2 or parts[1].endswith(".git"):
                if len(parts) == 2 and parts[1].endswith(".git"):
                    parts[1] = parts[1][:-4]
            if len(parts) < 2:
                raise IntakeError("لینک باید به یک مخزن مشخص اشاره کند.")
            return repo_ref(f"{parts[0]}/{parts[1]}")
        return repo_ref(raw)
    except (ValueError, GitHubError) as exc:
        if isinstance(exc, IntakeError):
            raise
        raise IntakeError(f"لینک مخزن قابل‌قبول نیست: {exc}") from exc


def _valid_https(value: Any) -> bool:
    try:
        parsed = urllib.parse.urlsplit(str(value or ""))
        return parsed.scheme == "https" and bool(parsed.hostname) and not parsed.username and not parsed.password
    except ValueError:
        return False


def _decode_content(client: GitHubClient, repo: str, path: str, branch: str) -> bytes:
    item = client.api_json(f"/repos/{repo}/contents/{urllib.parse.quote(path)}?ref={urllib.parse.quote(branch)}")
    if item.get("type") != "file" or item.get("encoding") != "base64":
        raise IntakeError(f"فایل {path} قابل خواندن نیست یا فایل عادی نیست.")
    raw = base64.b64decode(item.get("content", ""), validate=False)
    if len(raw) > 2 * 1024 * 1024:
        raise IntakeError(f"فایل {path} از حد مجاز ۲ مگابایت بزرگ‌تر است.")
    return raw


def _issue(checks: list[dict], code: str, title: str, detail: str, remediation: str, severity: str = "error"):
    checks.append({
        "code": code, "title": title, "detail": detail,
        "remediation": remediation, "severity": severity,
    })


def evaluate_repository(repository: str, client: GitHubClient) -> dict[str, Any]:
    """Run deterministic intake checks and return a detailed publisher-facing report."""
    repo = parse_github_repository(repository)
    checks: list[dict] = []
    result: dict[str, Any] = {
        "schema_version": 1, "repository": repo, "status": "needs_changes",
        "eligible": False, "checks": checks, "app": None,
    }

    metadata = client.api_json(f"/repos/{repo}")
    if metadata.get("private") or metadata.get("disabled"):
        _issue(checks, "repository_unavailable", "مخزن عمومی و فعال نیست",
               "مخزن باید عمومی و فعال باشد تا بررسی خودکار امکان‌پذیر شود.",
               "مخزن را Public کنید و در صورت غیرفعال بودن آن را فعال کنید.")
        return result
    if metadata.get("archived"):
        _issue(checks, "repository_archived", "مخزن آرشیو شده است",
               "مخزن آرشیو شده برای دریافت به‌روزرسانی قابل اتکا نیست.",
               "مخزن فعال پروژه را معرفی کنید.")
        return result

    branch = str(metadata.get("default_branch") or "main")
    tree = client.api_json(f"/repos/{repo}/git/trees/{urllib.parse.quote(branch)}?recursive=1")
    if tree.get("truncated"):
        _issue(checks, "tree_truncated", "ساختار مخزن کامل دریافت نشد",
               "GitHub فهرست فایل‌ها را به دلیل بزرگی مخزن ناقص برگرداند.",
               "مخزن را کوچک‌تر کنید یا ساختار سورس را در مخزن اختصاصی برنامه قرار دهید.")
    paths = {str(item.get("path", "")) for item in tree.get("tree", []) if item.get("type") == "blob"}
    if not any(p.lower() in ("readme", "readme.md", "readme.rst", "readme.txt") for p in paths):
        _issue(checks, "readme_missing", "README پیدا نشد",
               "مخزن باید راهنمای معرفی و ساخت پروژه داشته باشد.",
               "یک README.md شامل معرفی، قابلیت‌ها و روش ساخت اضافه کنید.")

    manifest = None
    try:
        manifest = json.loads(_decode_content(client, repo, MANIFEST_NAME, branch).decode("utf-8"))
        if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
            raise ValueError("schema_version باید عدد 1 باشد.")
    except Exception as exc:
        _issue(checks, "manifest_missing_or_invalid", "فایل معرفی برنامه موجود یا معتبر نیست",
               f"فایل ریشه {MANIFEST_NAME} باید JSON معتبر با schema_version برابر 1 باشد. جزئیات: {str(exc)[:300]}",
               "نمونه فایل idol-store.json را مطابق مستند ناشران در ریشه مخزن اضافه یا اصلاح کنید.")

    if manifest:
        for field, label in REQUIRED_FIELDS.items():
            value = manifest.get(field)
            if not isinstance(value, str) or not value.strip():
                _issue(checks, f"field_missing_{field}", f"اطلاعات «{label}» ناقص است",
                       f"فیلد {field} خالی یا نامعتبر است.",
                       f"فیلد {field} را در {MANIFEST_NAME} با مقدار واقعی تکمیل کنید.")
            elif len(value.strip()) > (4000 if field == "description" else 300):
                _issue(checks, f"field_too_long_{field}", f"اطلاعات «{label}» بیش از حد طولانی است",
                       f"فیلد {field} از محدودیت طول مجاز عبور کرده است.",
                       f"مقدار {field} را کوتاه‌تر کنید.")
        for field in ("icon_url", "website", "privacy_policy_url"):
            if manifest.get(field) and not _valid_https(manifest[field]):
                _issue(checks, f"invalid_{field}", f"لینک «{REQUIRED_FIELDS.get(field, field)}» معتبر نیست",
                       f"مقدار {field} باید یک URL معتبر HTTPS باشد.",
                       f"لینک HTTPS مستقیم و قابل‌دسترسی را در {MANIFEST_NAME} وارد کنید.")
        package = str(manifest.get("package_name") or "")
        if package and not PACKAGE_RE.fullmatch(package):
            _issue(checks, "invalid_package_name", "شناسه پکیج معتبر نیست",
                   f"مقدار {package!r} با قالب شناسه Android سازگار نیست.",
                   "شناسه واقعی applicationId را مانند com.example.app وارد کنید.")
        license_id = str(manifest.get("license_spdx") or "")
        if license_id and not SPDX_RE.fullmatch(license_id):
            _issue(checks, "invalid_spdx", "شناسه SPDX نامعتبر است",
                   "شناسه مجوز باید یک شناسه SPDX معتبر و دقیق باشد.",
                   "شناسه را از فهرست SPDX انتخاب کنید.")

    license_info = None
    try:
        license_info = client.api_json(f"/repos/{repo}/license")
        detected = str((license_info.get("license") or {}).get("spdx_id") or "NOASSERTION")
        declared = str((manifest or {}).get("license_spdx") or "")
        if detected in ("NOASSERTION", "null", ""):
            _issue(checks, "license_unrecognized", "مجوز مخزن قابل شناسایی نیست",
                   "GitHub نتوانست فایل مجوز ریشه را به یک مجوز شناخته‌شده نسبت دهد.",
                   "فایل LICENSE کامل و استاندارد و شناسه SPDX صحیح اضافه کنید.")
        elif detected not in SUPPORTED_LICENSES:
            _issue(checks, "license_not_supported", "مجوز خارج از سیاست فعلی Idol Store است",
                   f"مجوز شناسایی‌شده {detected} در فهرست مجوزهای پشتیبانی‌شده فعلی نیست.",
                   "مجوز سازگار انتخاب کنید یا درخواست بررسی سیاست مجوز ثبت کنید.")
        elif declared and declared != detected:
            _issue(checks, "license_mismatch", "مجوز اعلام‌شده با فایل LICENSE مغایرت دارد",
                   f"در manifest مقدار {declared} اعلام شده ولی GitHub مجوز {detected} را شناسایی کرده است.",
                   "فیلد license_spdx را با مجوز واقعی فایل LICENSE هماهنگ کنید.")
        else:
            checks.append({"code":"license_detected","title":"مجوز ریشه شناسایی شد",
                           "detail":f"مجوز {detected} با فهرست مجاز فعلی سازگار است.",
                           "severity":"info"})
    except GitHubError:
        _issue(checks, "license_missing", "فایل مجوز ریشه پیدا نشد",
               "GitHub در ریشه مخزن فایل مجوز قابل‌شناسایی پیدا نکرد.",
               "فایل LICENSE استاندارد را در ریشه مخزن اضافه کنید.")

    # Require source evidence: Android Gradle application module in the repository tree.
    gradle_paths = [p for p in paths if p.endswith(("build.gradle", "build.gradle.kts"))]
    if not gradle_paths:
        _issue(checks, "android_source_not_found", "ساختار سورس Android پیدا نشد",
               "هیچ فایل build.gradle یا build.gradle.kts در مخزن دیده نشد.",
               "مخزن سورس واقعی برنامه Android را معرفی کنید.")
    else:
        source_identity = {"status": "not_checked"}
        try:
            archive_url = f"https://codeload.github.com/{repo}/zip/refs/heads/{urllib.parse.quote(branch)}"
            archive = client.download(archive_url, MAX_SOURCE_BYTES)
            import tempfile
            with tempfile.TemporaryDirectory(prefix="idol-publisher-source-") as tmp:
                extracted = extract_zip_source(archive, Path(tmp))
                root = find_source_root(extracted)
                source_identity = identify_source_package(root, "source")
            declared = str((manifest or {}).get("package_name") or "")
            if source_identity.get("status") != "verified_source":
                _issue(checks, "source_package_unresolved", "شناسه برنامه از سورس به‌طور یکتا استخراج نشد",
                       f"وضعیت استخراج: {source_identity.get('status')}; جزئیات: {source_identity.get('reason') or source_identity.get('candidates') or 'شناسه یکتا پیدا نشد'}.",
                       "applicationId را به‌صورت ثابت در ماژول اصلی Android تعریف کنید و applicationIdSuffix یا چند شناسه متناقض را برطرف کنید.")
            elif source_identity.get("package_name") != declared:
                _issue(checks, "source_package_mismatch", "شناسه اعلام‌شده با سورس مغایرت دارد",
                       f"در manifest مقدار {declared!r} ولی در سورس مقدار {source_identity.get('package_name')!r} استخراج شد.",
                       "package_name را با applicationId واقعی هماهنگ کنید.")
            else:
                checks.append({"code":"source_package_match","title":"شناسه پکیج با سورس مطابقت دارد",
                               "detail":f"شناسه {declared} از سورس به‌صورت یکتا استخراج شد.",
                               "severity":"info"})
        except (GitHubError, UnsafeArchive, OSError, ValueError) as exc:
            _issue(checks, "source_archive_error", "دریافت یا بررسی سورس ناموفق بود",
                   str(exc)[:500], "دسترسی مخزن و سلامت آرشیو سورس را بررسی و درخواست را دوباره ارسال کنید.")

    # Latest stable release must contain APK(s); inspect every APK without executing it.
    release = None
    try:
        releases = client.api_json(f"/repos/{repo}/releases?per_page=20")
        stable = [r for r in releases if not r.get("draft") and not r.get("prerelease")]
        release = stable[0] if stable else None
    except GitHubError as exc:
        _issue(checks, "release_lookup_failed", "دریافت اطلاعات Release ناموفق بود",
               str(exc)[:300], "دسترسی عمومی Releaseها را فعال و دوباره تلاش کنید.")

    apk_package_names: set[str] = set()
    apk_assets = [a for a in (release or {}).get("assets", []) if str(a.get("name","")).lower().endswith(".apk")]
    if not release or not apk_assets:
        _issue(checks, "stable_apk_missing", "APK در آخرین Release پایدار پیدا نشد",
               "برای ثبت خودکار باید حداقل یک فایل APK در آخرین Release پایدار وجود داشته باشد.",
               "یک Release پایدار با APK امضاشده و قابل‌دریافت منتشر کنید.")
    else:
        for asset in apk_assets[:10]:
            name = str(asset.get("name") or "unnamed.apk")
            size = int(asset.get("size") or 0)
            if size <= 0 or size > MAX_ASSET_BYTES:
                _issue(checks, "apk_size_invalid", f"اندازه {name} خارج از محدوده است",
                       f"اندازه فایل {size} بایت است؛ سقف بررسی {MAX_ASSET_BYTES} بایت است.",
                       "APK معتبر با اندازه مجاز در Release قرار دهید.")
                continue
            try:
                data = client.download(str(asset.get("browser_download_url") or ""), MAX_ASSET_BYTES)
                import tempfile
                with tempfile.TemporaryDirectory(prefix="idol-publisher-apk-") as tmp:
                    apk_path = Path(tmp) / name
                    apk_path.write_bytes(data)
                    inspection = inspect_binary(apk_path)
                android = inspection.get("android_analysis") or {}
                package_name = str((android.get("manifest") or {}).get("package_name") or "")
                if inspection.get("status") != "inspected" or android.get("status") != "inspected":
                    _issue(checks, "apk_inspection_failed", f"بررسی {name} کامل نشد",
                           str(inspection.get("error") or android.get("error") or inspection.get("status"))[:400],
                           "یک APK استاندارد و قابل‌بررسی در Release قرار دهید.")
                elif inspection.get("apk_signature") != "verified":
                    _issue(checks, "apk_signature_unverified", f"امضای {name} تأیید نشد",
                           f"وضعیت امضای APK: {inspection.get('apk_signature')}.",
                           "APK را با امضای معتبر Android منتشر کنید؛ صرف وجود فایل امضا کافی نیست.")
                elif not PACKAGE_RE.fullmatch(package_name):
                    _issue(checks, "apk_package_missing", f"شناسه پکیج از {name} استخراج نشد",
                           "AndroidManifest داخل APK شناسه پکیج معتبر ارائه نکرد.",
                           "APK نهایی صحیح را در Release بارگذاری کنید.")
                else:
                    apk_package_names.add(package_name)
                    checks.append({"code":"apk_signature_verified","title":f"امضا و شناسه {name} بررسی شد",
                                   "detail":f"امضا از نظر رمزنگاری معتبر است؛ package={package_name}.",
                                   "severity":"info"})
            except (GitHubError, OSError, ValueError) as exc:
                _issue(checks, "apk_download_or_inspection_error", f"دریافت یا بررسی {name} ناموفق بود",
                       str(exc)[:400], "لینک Release و فایل APK را بررسی و دوباره ارسال کنید.")

    expected_package = str((manifest or {}).get("package_name") or "")
    if apk_package_names:
        if len(apk_package_names) != 1:
            _issue(checks, "apk_variants_package_conflict", "شناسه APKهای مختلف با هم یکسان نیست",
                   f"شناسه‌های استخراج‌شده: {', '.join(sorted(apk_package_names))}.",
                   "تمام variantها را با package name یکسان بسازید.")
        elif expected_package and next(iter(apk_package_names)) != expected_package:
            _issue(checks, "apk_package_mismatch", "شناسه APK با اطلاعات ناشر مغایرت دارد",
                   f"manifest={expected_package}; APK={next(iter(apk_package_names))}.",
                   "APK صحیح یا package_name در manifest را اصلاح کنید.")
        elif expected_package:
            checks.append({"code":"apk_package_match","title":"شناسه APK با اطلاعات ناشر مطابقت دارد",
                           "detail":f"تمام APKهای بررسی‌شده از شناسه {expected_package} استفاده می‌کنند.",
                           "severity":"info"})

    blocking = [c for c in checks if c.get("severity") == "error"]
    if not blocking and manifest and release and apk_package_names and expected_package:
        result["status"] = "approved"
        result["eligible"] = True
        result["app"] = {
            "id": expected_package,
            "name": manifest["name"].strip(),
            "developer": manifest["developer"].strip(),
            "category": manifest["category"].strip(),
            "description": manifest["description"].strip(),
            "packageName": expected_package,
            "github": f"https://github.com/{repo}",
            "website": manifest["website"].strip(),
            "iconUrl": manifest["icon_url"].strip(),
            "privacyPolicyUrl": manifest["privacy_policy_url"].strip(),
            "licenseSpdx": manifest["license_spdx"].strip(),
            "releaseTag": release.get("tag_name"),
            "downloadUrl": next(a["browser_download_url"] for a in apk_assets if a.get("browser_download_url")),
        }
    else:
        result["status"] = "needs_changes" if blocking else "incomplete"
    result["summary"] = {
        "passed": sum(1 for c in checks if c.get("severity") == "info"),
        "errors": len(blocking),
        "warnings": sum(1 for c in checks if c.get("severity") == "warning"),
    }
    result["publisher_note"] = (
        "اعتبار امضای APK به‌صورت رمزنگاری بررسی شده است؛ این بررسی به‌تنهایی اثبات نمی‌کند "
        "که کلید امضا متعلق به ناشر رسمی است. بررسی مجوز وابستگی‌ها نیز جداگانه در حال توسعه است."
    )
    return result


def _api_request(url: str, token: str, method: str = "GET", payload: dict | None = None):
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(
        url, data=body, method=method,
        headers={"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28",
                 "Authorization":f"Bearer {token}","Content-Type":"application/json",
                 "User-Agent":"Idol-Publisher-Intake/1"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read().decode("utf-8")) if response.status != 204 else {}


def _comment(issue_number: int, body: str, token: str):
    _api_request(f"https://api.github.com/repos/Alvandcode/idol-store-catalog/issues/{issue_number}/comments",
                 token, "POST", {"body": body})


def _publish_catalog_entry(app: dict, token: str):
    url = "https://api.github.com/repos/Alvandcode/idol-store-catalog/contents/apps.json"
    current = _api_request(url, token)
    content = json.loads(base64.b64decode(current["content"]).decode("utf-8"))
    apps = content.get("apps", [])
    duplicate = next((a for a in apps if str(a.get("packageName") or "").lower() == app["packageName"].lower()), None)
    if duplicate:
        if duplicate.get("github") == app["github"]:
            return "already_listed"
        raise IntakeError("این package name قبلاً با مخزن دیگری در کاتالوگ ثبت شده است.")
    apps.append(app)
    encoded = base64.b64encode((json.dumps(content, ensure_ascii=False, indent=2) + "\n").encode("utf-8")).decode("ascii")
    _api_request(url, token, "PUT", {
        "message": f"feat(catalog): auto-add {app['packageName']} after publisher review",
        "content": encoded, "sha": current["sha"],
    })
    return "published"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Automated Idol Store publisher intake")
    parser.add_argument("--repository", required=True)
    parser.add_argument("--issue", type=int, required=True)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    token = os.environ.get("GITHUB_TOKEN", "")
    if not token:
        parser.error("GITHUB_TOKEN is required in the trusted GitHub Actions workflow")
    try:
        report = evaluate_repository(args.repository, GitHubClient(api_call_budget=60))
        if report["eligible"] and not args.dry_run:
            outcome = _publish_catalog_entry(report["app"], token)
            report["catalog_result"] = outcome
        lines = [
            "## گزارش ارزیابی خودکار Idol Store",
            f"**مخزن:** https://github.com/{report['repository']}",
            f"**نتیجه:** {'تأیید و ثبت شد' if report['eligible'] else 'نیازمند اصلاح'}",
            f"**موفق:** {report.get('summary',{}).get('passed',0)} | **خطا:** {report.get('summary',{}).get('errors',0)}",
            "",
        ]
        for item in report["checks"]:
            mark = "✅" if item["severity"] == "info" else ("⚠️" if item["severity"] == "warning" else "❌")
            lines += [f"### {mark} {item['title']}", item["detail"], f"**راه اصلاح:** {item['remediation']}", ""]
        if report.get("eligible"):
            if report.get("catalog_result") == "already_listed":
                lines += ["این برنامه قبلاً با همین مخزن در کاتالوگ ثبت شده بود؛ رکورد تکراری ساخته نشد."]
            else:
                lines += ["برنامه از شروط خودکار فعلی عبور کرد و به کاتالوگ اضافه شد. انتشار نسخه جدید در اپ به همگام‌سازی بعدی کاتالوگ وابسته است."]
        lines += ["", f"> {report.get('publisher_note','')}"]
        _comment(args.issue, "\n".join(lines), token)
        return 0 if report["eligible"] else 2
    except Exception as exc:
        try:
            _comment(args.issue, "## خطای پردازش درخواست ناشر\n\nبررسی به دلیل خطای فنی کامل نشد؛ این خطا به معنی رد برنامه نیست.\n\n```text\n" + str(exc)[:1500] + "\n```\n\nپس از رفع اختلال، درخواست را دوباره ارسال کنید.", token)
        except Exception:
            pass
        print(f"publisher intake failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
