import io
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from scanner.github_client import (
    GitHubClient, validate_url, repo_ref, SSRFBlocked, GitHubError, RateLimitError,
    _SafeRedirectHandler,
)


class GitHubClientTest(unittest.TestCase):
    def test_valid_github_urls_accepted(self):
        validate_url("https://github.com/a/b/releases/download/v1/x.apk")
        validate_url("https://api.github.com/repos/a/b")
        validate_url("https://codeload.github.com/a/b/legacy.zip/refs/tags/v1")
        validate_url("https://release-assets.githubusercontent.com/assets/123")

    def test_ssrf_blocked_non_https(self):
        with self.assertRaises(SSRFBlocked):
            validate_url("http://api.github.com/repos/a/b")

    def test_ssrf_blocked_internal_hosts(self):
        for url in ("https://169.254.169.254/latest/meta-data", "https://localhost/x",
                    "https://10.0.0.1/x", "https://evil.example.com/x"):
            with self.assertRaises(SSRFBlocked):
                validate_url(url)

    def test_nonstandard_ports_are_rejected(self):
        for url in ("https://api.github.com:8443/repos/a/b",
                    "https://github.com:444/a/b"):
            with self.assertRaises(SSRFBlocked):
                validate_url(url)

    def test_url_userinfo_and_fragments_are_rejected(self):
        for url in ("https://user:pass@github.com/a/b",
                    "https://github.com/a/b#fragment"):
            with self.assertRaises(SSRFBlocked):
                validate_url(url)

    def test_api_token_is_not_sent_to_download_or_cdn_hosts(self):
        client = GitHubClient(token="test-secret")
        self.assertIn("Authorization", client._headers(False, "api.github.com"))
        self.assertNotIn("Authorization", client._headers(True, "github.com"))
        self.assertNotIn("Authorization", client._headers(True, "release-assets.githubusercontent.com"))

    def test_per_app_api_budget_is_enforced_before_extra_request(self):
        client = GitHubClient(api_call_budget=1)
        with patch.object(client, "_open", return_value=io.BytesIO(b"{}")) as request:
            self.assertEqual(client.api_json("/repos/a/b"), {})
            with self.assertRaises(RateLimitError):
                client.api_json("/repos/a/b/releases")
            self.assertEqual(request.call_count, 1)
            self.assertEqual(client.calls, 1)

    def test_api_retries_consume_the_same_request_budget(self):
        client = GitHubClient(api_call_budget=1)
        transient = urllib.error.HTTPError(
            "https://api.github.com/repos/a/b", 503, "unavailable", {}, None
        )
        with patch.object(client, "_open", side_effect=[transient, io.BytesIO(b"{}")]) as request, \
             patch("scanner.github_client.time.sleep"):
            with self.assertRaises(RateLimitError):
                client.api_json("/repos/a/b")
        self.assertEqual(request.call_count, 1)
        self.assertEqual(client.calls, 1)

    def test_api_redirects_consume_the_per_app_budget(self):
        client = GitHubClient(api_call_budget=1)
        handler = _SafeRedirectHandler(client)
        first = urllib.request.Request("https://github.com/owner/repo/download")
        redirected = handler.redirect_request(
            first, None, 302, "Found", {},
            "https://api.github.com/repos/owner/repo/releases",
        )
        self.assertIsNotNone(redirected)
        self.assertEqual(client.calls, 1)
        second = urllib.request.Request("https://github.com/owner/repo/download")
        with self.assertRaises(RateLimitError):
            handler.redirect_request(
                second, None, 302, "Found", {},
                "https://api.github.com/repos/owner/repo/releases",
            )
        self.assertEqual(client.calls, 1)

    def test_repo_ref_accepts_owner_slash_repo(self):
        self.assertEqual(repo_ref("2dust/v2rayNG"), "2dust/v2rayNG")

    def test_repo_ref_accepts_full_url(self):
        self.assertEqual(repo_ref("https://github.com/2dust/v2rayNG"), "2dust/v2rayNG")
        self.assertEqual(repo_ref("https://github.com/2dust/v2rayNG.git"), "2dust/v2rayNG")
        self.assertEqual(repo_ref("https://github.com/2dust/v2rayNG/releases"), "2dust/v2rayNG")

    def test_repo_ref_rejects_non_github(self):
        with self.assertRaises(SSRFBlocked):
            repo_ref("https://gitlab.com/a/b")

    def test_repo_ref_rejects_path_traversal_segments(self):
        for value in (
            "../evil", "owner/..", "./repo",
            "https://github.com/owner/../evil",
        ):
            with self.assertRaises(GitHubError):
                repo_ref(value)

    def test_repo_ref_rejects_shell_metacharacters(self):
        with self.assertRaises(GitHubError):
            repo_ref("a/b; rm -rf /")
        with self.assertRaises(GitHubError):
            repo_ref("a/b && curl evil")


if __name__ == "__main__":
    unittest.main()
