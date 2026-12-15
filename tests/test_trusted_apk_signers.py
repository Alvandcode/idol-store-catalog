import json
import tempfile
import unittest
from pathlib import Path

from scanner.trusted_apk_signers import evaluate_trusted_apk_signer


class TrustedApkSignerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.policy = Path(self.tmp.name) / "trusted-apk-signers.json"
        self.repo = "publisher/example-app"
        self.package = "com.publisher.example"
        self.cert_a = "a" * 64
        self.cert_b = "b" * 64
        self.binary = {
            "apk_signature": "verified",
            "apk_signers": [{"certificate_sha256": self.cert_a}],
        }
        self._write_policy({
            "schema_version": 1,
            "repositories": {
                self.repo: {
                    "package_name": self.package,
                    "approved_signer_sets": [[self.cert_a]],
                    "reviewed_at": "2026-12-15",
                    "evidence_url": "https://publisher.example/downloads",
                }
            },
        })

    def _write_policy(self, payload):
        self.policy.write_text(json.dumps(payload), encoding="utf-8")

    def _evaluate(self, repo=None, package_name=None, binary=None):
        return evaluate_trusted_apk_signer(
            repo=repo or self.repo,
            package_name=self.package if package_name is None else package_name,
            binary=self.binary if binary is None else binary,
            policy_path=self.policy,
        )

    def test_exact_verified_signer_and_package_match(self):
        result = self._evaluate()
        self.assertEqual(result["status"], "match")
        self.assertEqual(result["actual_certificate_sha256"], [self.cert_a])

    def test_unexpected_signer_is_reported_as_mismatch(self):
        result = self._evaluate(binary={
            "apk_signature": "verified",
            "apk_signers": [{"certificate_sha256": self.cert_b}],
        })
        self.assertEqual(result["status"], "mismatch")
        self.assertEqual(result["approved_signer_sets"], [[self.cert_a]])

    def test_package_name_mismatch_is_reported(self):
        result = self._evaluate(package_name="com.attacker.repacked")
        self.assertEqual(result["status"], "package_mismatch")

    def test_unknown_repository_is_not_auto_enrolled(self):
        result = self._evaluate(repo="publisher/new-app")
        self.assertEqual(result["status"], "not_enrolled")

    def test_unverified_apk_signer_does_not_match_baseline(self):
        result = self._evaluate(binary={"apk_signature": "unverified", "apk_signers": []})
        self.assertEqual(result["status"], "unverified")

    def test_explicit_key_rotation_set_is_accepted(self):
        self._write_policy({
            "schema_version": 1,
            "repositories": {
                self.repo: {
                    "package_name": self.package,
                    "approved_signer_sets": [[self.cert_a], [self.cert_b]],
                    "reviewed_at": "2026-12-15",
                    "evidence_url": "https://publisher.example/rotation-notice",
                }
            },
        })
        result = self._evaluate(binary={
            "apk_signature": "verified",
            "apk_signers": [{"certificate_sha256": self.cert_b}],
        })
        self.assertEqual(result["status"], "match")
        self.assertEqual(result["approved_signer_set_index"], 1)

    def test_multiple_signers_are_order_independent(self):
        self._write_policy({
            "schema_version": 1,
            "repositories": {
                self.repo: {
                    "package_name": self.package,
                    "approved_signer_sets": [[self.cert_a, self.cert_b]],
                    "reviewed_at": "2026-12-15",
                    "evidence_url": "https://publisher.example/signers",
                }
            },
        })
        result = self._evaluate(binary={
            "apk_signature": "verified",
            "apk_signers": [
                {"certificate_sha256": self.cert_b},
                {"certificate_sha256": self.cert_a},
            ],
        })
        self.assertEqual(result["status"], "match")

    def test_malformed_baseline_fails_closed(self):
        self._write_policy({
            "schema_version": 1,
            "repositories": {
                self.repo: {
                    "package_name": self.package,
                    "approved_signer_sets": [["not-a-sha256"]],
                    "reviewed_at": "2026-12-15",
                    "evidence_url": "https://publisher.example/signers",
                }
            },
        })
        self.assertEqual(self._evaluate()["status"], "policy_error")

    def test_missing_policy_is_not_treated_as_trusted(self):
        missing = Path(self.tmp.name) / "missing.json"
        result = evaluate_trusted_apk_signer(
            repo=self.repo, package_name=self.package, binary=self.binary,
            policy_path=missing,
        )
        self.assertEqual(result["status"], "policy_missing")


if __name__ == "__main__":
    unittest.main()
