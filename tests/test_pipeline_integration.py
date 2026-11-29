"""End-to-end pipeline tests using a fake GitHub client and real scan wrappers.

An unsupported release asset deliberately keeps the coverage below 100%, so
these tests are independent of which optional scanner binaries are installed.
"""
import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from scanner import models
from scanner.cache import ResultCache
from scanner.config import AppConfig
from scanner.false_positives import FalsePositiveRegistry
from scanner.pipeline import scan_app


class FakeClient:
    def __init__(self):
        self.calls = 0

    def api_json(self, path):
        self.calls += 1
        if "releases" not in path:
            return {"description": "fake"}
        return [{
            "id": 77,
            "tag_name": "v1.2.3",
            "draft": False,
            "prerelease": False,
            "published_at": "2026-01-01T00:00:00Z",
            "assets": [
                {"id": 1, "name": "app.apk", "size": 10,
                 "browser_download_url": "https://github.com/a/b/releases/download/v1.2.3/app.apk"},
                {"id": 2, "name": "notes.txt", "size": 5,
                 "browser_download_url": "https://github.com/a/b/releases/download/v1.2.3/notes.txt"},
                {"id": 3, "name": "unknown.pkgx", "size": 5,
                 "browser_download_url": "https://github.com/a/b/releases/download/v1.2.3/unknown.pkgx"},
            ],
        }]

    def download(self, url, max_bytes):
        self.calls += 1
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as archive:
            if "/legacy.zip/refs/tags/" in url or "/zipball/" in url:
                archive.writestr("repo-v1.2.3/main.py", "print('hello')\n")
            elif url.endswith("app.apk"):
                archive.writestr("AndroidManifest.xml", b"\x03\x00")
                archive.writestr("classes.dex", b"dex\n")
            else:
                archive.writestr("notes.txt", b"hi")
        return buf.getvalue()


APP = {"id": "test.app", "name": "TestApp", "github": "https://github.com/a/b"}


class PipelineIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cache = ResultCache(self.root / "cache")
        self.fp = FalsePositiveRegistry(self.root / "fp.json")
        self.config = AppConfig(
            max_asset_bytes=700 * 1024 * 1024,
            max_source_bytes=300 * 1024 * 1024,
        )
        # Pipeline orchestration tests are deterministic; each engine wrapper
        # has its own focused tests and is not re-run for every fixture case.
        self._engine_patches = [
            patch("scanner.pipeline.verify_attestation", return_value={"status": "verified", "available": True}),
            patch("scanner.pipeline.clamav.scan", return_value={
                "engine": "clamav", "available": True, "status": "no_detection",
                "detections": [],
            }),
            patch("scanner.pipeline.osv.scan", return_value={
                "engine": "osv-scanner", "available": True,
                "status": "no_manifests", "vulnerabilities": [],
            }),
            patch("scanner.pipeline.yara.scan", return_value={
                "engine": "yara", "available": True, "status": "no_detection",
                "detections": [],
            }),
            patch("scanner.pipeline.semgrep.scan", return_value={
                "engine": "semgrep", "available": True,
                "status": "no_findings", "findings": [],
            }),
            patch("scanner.pipeline.gitleaks.scan", return_value={
                "engine": "gitleaks", "available": True,
                "status": "no_findings", "findings": [],
            }),
            patch("scanner.pipeline.binary_inspect.inspect", return_value={
                "engine": "binary-inspection", "available": True,
                "status": "inspected", "flags": [], "apk_signature": "verified",
                "android_analysis": {"status": "inspected", "available": True, "findings": []},
            }),
        ]
        for engine_patch in self._engine_patches:
            engine_patch.start()
            self.addCleanup(engine_patch.stop)

    def test_unsupported_asset_reduces_trust_coverage(self):
        entry = scan_app(APP, FakeClient(), self.config, self.root, self.cache, self.fp)
        self.assertEqual(entry["overall_status"], models.INCOMPLETE)
        self.assertEqual(entry["status"], "incomplete")
        self.assertEqual(entry["release_version"], "v1.2.3")
        self.assertEqual(len(entry["source_scan"]["sha256_source_archive"]), 64)
        self.assertTrue(entry["scanned_assets"][0]["integrity_verified"])
        self.assertFalse(any(item["name"] == "notes.txt" for item in entry["skipped_files"]))
        self.assertTrue(any(item["name"] == "unknown.pkgx" for item in entry["skipped_files"]))
        self.assertTrue(entry["coverage_gaps"])
        self.assertGreaterEqual(entry["trust_percent"], 1)
        self.assertLess(entry["trust_percent"], 100)
        self.assertLess(entry["assessment_coverage_percent"], 100)

    def test_rejected_source_archive_does_not_skip_release_asset_scans(self):
        from scanner.extractor import UnsafeArchive

        class SymlinkSourceClient(FakeClient):
            def download(self, url, max_bytes):
                if "/legacy.zip/refs/tags/" in url or "/zipball/" in url:
                    raise UnsafeArchive("Symlink entry rejected in source archive")
                return super().download(url, max_bytes)

        entry = scan_app(
            APP, SymlinkSourceClient(), self.config, self.root, self.cache, self.fp
        )

        self.assertEqual(entry["overall_status"], models.INCOMPLETE)
        self.assertEqual(entry["source_scan"]["status"], "scan_error")
        self.assertEqual(entry["source_scan"]["clamav"]["status"], "scan_error")
        self.assertEqual(len(entry["scanned_assets"]), 1)
        self.assertEqual(entry["scanned_assets"][0]["name"], "app.apk")
        self.assertTrue(entry["scanned_assets"][0]["integrity_verified"])
        self.assertFalse(entry["scan_errors"])
        self.assertTrue(any("release assets will still be scanned" in warning
                            for warning in entry["warnings"]))

    def test_incomplete_result_is_not_reused_from_cache(self):
        scan_app(APP, FakeClient(), self.config, self.root, self.cache, self.fp)
        second = scan_app(APP, FakeClient(), self.config, self.root, self.cache, self.fp)
        self.assertFalse(second["from_cache"])
        self.assertEqual(second["overall_status"], models.INCOMPLETE)

    def test_rate_limit_is_propagated_to_the_cli_layer(self):
        from scanner.github_client import RateLimitError

        class LimitedClient(FakeClient):
            def api_json(self, path):
                raise RateLimitError("per-app API budget exhausted")

        with self.assertRaises(RateLimitError):
            scan_app(
                APP, LimitedClient(), self.config, self.root, self.cache, self.fp
            )

    def test_no_stable_release_returns_minimum_score(self):
        class NoReleaseClient(FakeClient):
            def api_json(self, path):
                return [] if "releases" in path else {"description": "fake"}

        entry = scan_app(APP, NoReleaseClient(), self.config, self.root, self.cache, self.fp)
        self.assertEqual(entry["overall_status"], models.NOT_SCANNED)
        self.assertEqual(entry["status"], "not_scanned")
        self.assertEqual(entry["trust_percent"], 1)
        self.assertEqual(entry["assessment_coverage_percent"], 0)

    def test_download_error_is_recorded_and_reduces_coverage(self):
        class FailingAssetClient(FakeClient):
            def download(self, url, max_bytes):
                if url.endswith(".apk"):
                    from scanner.github_client import GitHubError
                    raise GitHubError("HTTP 500")
                return super().download(url, max_bytes)

        entry = scan_app(APP, FailingAssetClient(), self.config, self.root, self.cache, self.fp)
        asset = entry["scanned_assets"][0]
        self.assertEqual(asset["status"], "download_or_scan_error")
        self.assertIsNone(asset["sha256"])
        self.assertEqual(entry["overall_status"], models.INCOMPLETE)
        self.assertGreaterEqual(entry["trust_percent"], 1)

    def test_size_limited_asset_reduces_coverage(self):
        class HugeAssetClient(FakeClient):
            def api_json(self, path):
                data = super().api_json(path)
                if "releases" in path:
                    data[0]["assets"][0]["size"] = 2 * 1024 * 1024 * 1024
                return data

        entry = scan_app(APP, HugeAssetClient(), self.config, self.root, self.cache, self.fp)
        self.assertEqual(entry["scanned_assets"][0]["status"], "not_scanned_size_limit")
        self.assertEqual(entry["overall_status"], models.INCOMPLETE)

    def test_verified_signer_change_from_previous_release_is_flagged(self):
        class HistoryClient(FakeClient):
            def api_json(self, path):
                data = super().api_json(path)
                if "releases" in path:
                    data.append({
                        "id": 76, "tag_name": "v1.2.2", "draft": False,
                        "prerelease": False, "assets": [{
                            "id": 4, "name": "app.apk", "size": 10,
                            "browser_download_url": "https://github.com/a/b/releases/download/v1.2.2/app.apk",
                        }],
                    })
                return data

        current_digest = "a" * 64
        previous_digest = "b" * 64
        binary_result = {
            "engine": "binary-inspection", "available": True,
            "status": "inspected", "flags": [], "apk_signature": "verified",
            "apk_signers": [{"certificate_sha256": current_digest}],
            "android_analysis": {"status": "inspected", "available": True, "findings": []},
        }
        previous_signing = {
            "status": "verified",
            "signers": [{"certificate_sha256": previous_digest}],
        }
        with patch("scanner.pipeline.binary_inspect.inspect", return_value=binary_result), \
             patch("scanner.pipeline.binary_inspect.inspect_signers", return_value=previous_signing):
            entry = scan_app(APP, HistoryClient(), self.config, self.root, self.cache, self.fp)

        comparison = entry["release_history"]["comparisons"][0]
        self.assertEqual(comparison["status"], "signer_changed")
        self.assertTrue(comparison["signer_changed"])
        self.assertIn("apk_signer_changed", entry["scanned_assets"][0]["binary"]["flags"])
        self.assertEqual(entry["scanned_assets"][0]["status"], "suspicious_content")
        self.assertTrue(any(f["engine"] == "binary-inspection" for f in entry["trust_findings"]))
        self.assertEqual(entry["risk_level"], "high")

    def test_previous_release_digest_mismatch_is_flagged_and_scored(self):
        class HistoryDigestClient(FakeClient):
            def api_json(self, path):
                data = super().api_json(path)
                if "releases" in path:
                    data.append({
                        "id": 76, "tag_name": "v1.2.2", "draft": False,
                        "prerelease": False, "assets": [{
                            "id": 4, "name": "app.apk", "size": 10,
                            "digest": "sha256:" + ("0" * 64),
                            "browser_download_url": "https://github.com/a/b/releases/download/v1.2.2/app.apk",
                        }],
                    })
                return data

        with patch("scanner.pipeline.binary_inspect.inspect_signers", return_value={
            "status": "verified",
            "signers": [{"certificate_sha256": "b" * 64}],
        }):
            entry = scan_app(
                APP, HistoryDigestClient(), self.config, self.root, self.cache, self.fp
            )

        comparison = entry["release_history"]["comparisons"][0]
        self.assertEqual(comparison["status"], "previous_digest_mismatch")
        self.assertIn(
            "apk_previous_release_digest_mismatch",
            entry["scanned_assets"][0]["binary"]["flags"],
        )
        self.assertTrue(any(
            finding["engine"] == "binary-inspection"
            and finding["severity"] == "high"
            for finding in entry["trust_findings"]
        ))

    def test_release_provenance_records_resolved_tag_commit(self):
        class ProvenanceClient(FakeClient):
            def api_json(self, path):
                if "/commits/" in path:
                    self.calls += 1
                    return {"sha": "a" * 40}
                return super().api_json(path)

        entry = scan_app(
            APP, ProvenanceClient(), self.config, self.root, self.cache, self.fp
        )
        provenance = entry["release_provenance"]
        self.assertEqual(provenance["tag_name"], "v1.2.3")
        self.assertEqual(provenance["tag_commit_sha"], "a" * 40)
        self.assertEqual(provenance["tag_commit_status"], "resolved")

    def test_publisher_digest_mismatch_invalidates_asset_integrity(self):
        class DigestMismatchClient(FakeClient):
            def api_json(self, path):
                data = super().api_json(path)
                if "releases" in path:
                    data[0]["assets"][0]["digest"] = "sha256:" + ("0" * 64)
                return data

        entry = scan_app(
            APP, DigestMismatchClient(), self.config, self.root, self.cache, self.fp
        )
        asset = entry["scanned_assets"][0]
        self.assertEqual(asset["release_digest_status"], "mismatch")
        self.assertFalse(asset["integrity_verified"])
        self.assertIn("integrity_not_verified", " ".join(entry["coverage_gaps"]))
        self.assertEqual(entry["overall_status"], models.INCOMPLETE)

    def test_publisher_digest_match_is_recorded(self):
        import hashlib

        class DigestMatchClient(FakeClient):
            def __init__(self):
                super().__init__()
                self.cached_payloads = {}

            def download(self, url, max_bytes):
                if url not in self.cached_payloads:
                    self.cached_payloads[url] = super().download(url, max_bytes)
                return self.cached_payloads[url]

            def api_json(self, path):
                data = super().api_json(path)
                if "releases" in path:
                    payload = self.download(data[0]["assets"][0]["browser_download_url"], 1024)
                    data[0]["assets"][0]["digest"] = "sha256:" + hashlib.sha256(payload).hexdigest()
                return data

        entry = scan_app(
            APP, DigestMatchClient(), self.config, self.root, self.cache, self.fp
        )
        asset = entry["scanned_assets"][0]
        self.assertEqual(asset["release_digest_status"], "verified")
        self.assertTrue(asset["integrity_verified"])

    def test_android_static_finding_is_visible_on_asset(self):
        binary_result = {
            "engine": "binary-inspection", "available": True,
            "status": "inspected", "flags": [], "apk_signature": "verified",
            "android_analysis": {
                "status": "inspected", "available": True,
                "findings": [{
                    "category": "dynamic_code_loading", "severity": "high",
                    "penalty": 12, "evidence": ["DexClassLoader"],
                }],
            },
        }
        with patch("scanner.pipeline.binary_inspect.inspect", return_value=binary_result):
            entry = scan_app(APP, FakeClient(), self.config, self.root, self.cache, self.fp)
        self.assertEqual(entry["scanned_assets"][0]["status"], "suspicious_content")
        self.assertEqual(entry["risk_level"], "high")
        self.assertTrue(any(
            finding["engine"] == "android-static-analysis"
            for finding in entry["trust_findings"]
        ))

    def test_attestation_budget_caps_verification_and_marks_remaining_assets(self):
        from scanner.config import MAX_ATTESTATION_CHECKS_PER_APP

        class ManyAssetsClient(FakeClient):
            def api_json(self, path):
                data = super().api_json(path)
                if "releases" in path:
                    data[0]["assets"] = [
                        {
                            "id": index + 1,
                            "name": f"app-{index:02d}.apk",
                            "size": 10,
                            "browser_download_url": (
                                f"https://github.com/a/b/releases/download/v1.2.3/app-{index:02d}.apk"
                            ),
                        }
                        for index in range(MAX_ATTESTATION_CHECKS_PER_APP + 1)
                    ]
                return data

        with patch(
            "scanner.pipeline.verify_attestation",
            return_value={"status": "verified", "available": True},
        ) as verify:
            entry = scan_app(
                APP, ManyAssetsClient(), self.config, self.root, self.cache, self.fp
            )

        self.assertEqual(verify.call_count, MAX_ATTESTATION_CHECKS_PER_APP)
        self.assertEqual(len(entry["scanned_assets"]), MAX_ATTESTATION_CHECKS_PER_APP + 1)
        self.assertEqual(
            entry["scanned_assets"][-1]["attestation"]["status"], "budget_exhausted"
        )
        self.assertTrue(any(
            "artifact_attestation:budget_exhausted" in gap
            for gap in entry["coverage_gaps"]
        ))
        self.assertEqual(entry["overall_status"], models.INCOMPLETE)

    def test_result_is_json_serializable_and_contains_score(self):
        import json
        entry = scan_app(APP, FakeClient(), self.config, self.root, self.cache, self.fp)
        serialized = json.dumps(entry, ensure_ascii=False)
        self.assertIn('"release_version": "v1.2.3"', serialized)
        self.assertIn('"trust_percent"', serialized)
        self.assertIn('"assessment_coverage_percent"', serialized)


if __name__ == "__main__":
    unittest.main()
