import unittest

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


if __name__ == "__main__":
    unittest.main()
