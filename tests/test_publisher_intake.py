import unittest
import base64
import json
from unittest.mock import patch

from scanner.publisher_intake import parse_github_repository, _valid_https, PACKAGE_RE


class PublisherIntakeTests(unittest.TestCase):
    def test_accepts_canonical_https_repository(self):
        self.assertEqual(
            parse_github_repository("https://github.com/Example/Android-App"),
            "Example/Android-App",
        )

    def test_accepts_owner_repo_reference(self):
        self.assertEqual(parse_github_repository("Example/Android-App"), "Example/Android-App")

    def test_rejects_non_github_hosts_and_http(self):
        for value in (
            "http://github.com/Example/App",
            "https://github.example/Example/App",
            "https://user:pass@github.com/Example/App",
            "https://github.com.evil.test/Example/App",
        ):
            with self.subTest(value=value), self.assertRaises(Exception):
                parse_github_repository(value)

    def test_rejects_repository_path_traversal(self):
        with self.assertRaises(Exception):
            parse_github_repository("https://github.com/../App")

    def test_requires_https_for_external_metadata_urls(self):
        self.assertTrue(_valid_https("https://example.org/privacy"))
        self.assertFalse(_valid_https("http://example.org/privacy"))
        self.assertFalse(_valid_https("javascript:alert(1)"))
        self.assertFalse(_valid_https("https://user@example.org/privacy"))

    def test_android_package_name_validation(self):
        self.assertTrue(PACKAGE_RE.fullmatch("org.example.application"))
        self.assertFalse(PACKAGE_RE.fullmatch("example"))
        self.assertFalse(PACKAGE_RE.fullmatch("org.example."))
        self.assertFalse(PACKAGE_RE.fullmatch("org.example;malicious"))



    def _evaluate_with_fake_repository(self, *, source_package="org.example.application",
                                      apk_package="org.example.application", signature="verified"):
        manifest = {
            "schema_version": 1, "name": "Example App", "developer": "Example Publisher",
            "category": "Tools", "description": "Example application description",
            "package_name": "org.example.application", "license_spdx": "GPL-3.0",
            "icon_url": "https://example.org/icon.png", "website": "https://example.org",
            "privacy_policy_url": "https://example.org/privacy"
        }
        encoded = base64.b64encode(json.dumps(manifest).encode()).decode()
        class FakeClient:
            def api_json(self, path):
                if path == "/repos/publisher/example":
                    return {"private": False, "disabled": False, "archived": False, "default_branch": "main"}
                if path.startswith("/repos/publisher/example/git/trees/"):
                    return {"truncated": False, "tree": [
                        {"type": "blob", "path": "README.md"},
                        {"type": "blob", "path": "app/build.gradle.kts"}
                    ]}
                if path.startswith("/repos/publisher/example/contents/idol-store.json"):
                    return {"type": "file", "encoding": "base64", "content": encoded}
                if path == "/repos/publisher/example/license":
                    return {"license": {"spdx_id": "GPL-3.0"}}
                if path == "/repos/publisher/example/releases?per_page=20":
                    return [{"draft": False, "prerelease": False, "tag_name": "v1.0.0",
                             "assets": [{"name": "app.apk", "size": 100,
                                         "browser_download_url": "https://github.com/publisher/example/releases/download/v1/app.apk"}]}]
                raise AssertionError("Unexpected GitHub API path: " + path)
            def download(self, url, limit):
                return b"test archive or apk"

        inspection = {
            "status": "inspected", "apk_signature": signature,
            "android_analysis": {"status": "inspected", "manifest": {"package_name": apk_package}}
        }
        with patch("scanner.publisher_intake.extract_zip_source", side_effect=lambda data, dest: dest), \
             patch("scanner.publisher_intake.find_source_root", side_effect=lambda dest: dest), \
             patch("scanner.publisher_intake.identify_source_package",
                   return_value={"status": "verified_source", "package_name": source_package}), \
             patch("scanner.publisher_intake.inspect_binary", return_value=inspection):
            from scanner.publisher_intake import evaluate_repository
            return evaluate_repository("https://github.com/publisher/example", FakeClient())

    def test_complete_matching_submission_is_eligible(self):
        report = self._evaluate_with_fake_repository()
        self.assertTrue(report["eligible"])
        self.assertEqual(report["status"], "approved")
        self.assertEqual(report["app"]["packageName"], "org.example.application")

    def test_source_and_manifest_package_mismatch_blocks_submission(self):
        report = self._evaluate_with_fake_repository(source_package="org.example.other")
        self.assertFalse(report["eligible"])
        self.assertIn("source_package_mismatch", {item["code"] for item in report["checks"]})

    def test_unverified_apk_signature_blocks_submission(self):
        report = self._evaluate_with_fake_repository(signature="present_unverified")
        self.assertFalse(report["eligible"])
        self.assertIn("apk_signature_unverified", {item["code"] for item in report["checks"]})

    def test_apk_and_manifest_package_mismatch_blocks_submission(self):
        report = self._evaluate_with_fake_repository(apk_package="org.example.other")
        self.assertFalse(report["eligible"])
        self.assertIn("apk_package_mismatch", {item["code"] for item in report["checks"]})

if __name__ == "__main__":
    unittest.main()
