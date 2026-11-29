import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scanner.attestation import verify_attestation


class AttestationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "app.apk"
        self.path.write_bytes(b"sample apk bytes")
        self.digest = hashlib.sha256(b"sample apk bytes").hexdigest()

    @patch("scanner.attestation.shutil.which", return_value="/usr/bin/gh")
    @patch("scanner.attestation.subprocess.run")
    def test_verified_attestation_must_bind_exact_downloaded_digest(self, run, _which):
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=json.dumps([{
                "verificationResult": {
                    "statement": {
                        "predicateType": "https://slsa.dev/provenance/v1",
                        "subject": [{"digest": {"sha256": self.digest}}],
                    },
                    "signature": {"certificate": {
                        "sourceRepositoryIdentifier": "123",
                        "sourceRepository": "owner/repo",
                        "sourceRepositoryRef": "refs/tags/v1.0.0",
                        "workflow": "owner/repo/.github/workflows/release.yml",
                    }},
                },
            }]), stderr="",
        )
        result = verify_attestation(self.path, repo="owner/repo", source_ref="refs/tags/v1.0.0")
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["sha256"], self.digest)
        command = run.call_args.args[0]
        self.assertIn("--signer-repo", command)
        self.assertIn("owner/repo", command)
        self.assertIn("--source-ref", command)
        self.assertIn("refs/tags/v1.0.0", command)
        self.assertFalse(run.call_args.kwargs["shell"])

    @patch("scanner.attestation.shutil.which", return_value="/usr/bin/gh")
    @patch("scanner.attestation.subprocess.run")
    def test_verified_record_for_different_digest_is_not_accepted(self, run, _which):
        run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=json.dumps([{
                "verificationResult": {"statement": {
                    "subject": [{"digest": {"sha256": "0" * 64}}],
                }},
            }]), stderr="",
        )
        result = verify_attestation(self.path, repo="owner/repo", source_ref="refs/tags/v1")
        self.assertEqual(result["status"], "subject_mismatch")

    @patch("scanner.attestation.shutil.which", return_value="/usr/bin/gh")
    @patch("scanner.attestation.subprocess.run")
    def test_nonzero_cli_exit_is_unverified_not_verified(self, run, _which):
        run.return_value = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="no bundle")
        result = verify_attestation(self.path, repo="owner/repo", source_ref="refs/tags/v1")
        self.assertEqual(result["status"], "unverified")

    @patch("scanner.attestation.shutil.which", return_value=None)
    def test_missing_cli_is_unavailable(self, _which):
        result = verify_attestation(self.path, repo="owner/repo", source_ref="refs/tags/v1")
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["available"])

    @patch("scanner.attestation.shutil.which", return_value="/usr/bin/gh")
    @patch("scanner.attestation.subprocess.run")
    def test_malformed_cli_json_is_not_accepted(self, run, _which):
        run.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout="not json", stderr="")
        result = verify_attestation(self.path, repo="owner/repo", source_ref="refs/tags/v1")
        self.assertEqual(result["status"], "malformed_output")

    def test_external_reusable_workflow_requires_exact_allowlisted_identity(self):
        policy = Path(self.tmp.name) / "trusted-signers.json"
        policy.write_text(json.dumps({
            "schema_version": 1,
            "repositories": {
                "owner/repo": [{
                    "repository": "security/build-workflows",
                    "workflow": ".github/workflows/release-provenance.yml",
                    "source_ref": "refs/heads/release-build",
                }]
            },
        }), encoding="utf-8")
        output = json.dumps([{
            "verificationResult": {
                "statement": {
                    "predicateType": "https://slsa.dev/provenance/v1",
                    "subject": [{"digest": {"sha256": self.digest}}],
                },
                "signature": {"certificate": {
                    "sourceRepositoryIdentifier": "123",
                    "sourceRepository": "owner/repo",
                    "sourceRepositoryRef": "refs/heads/release-build",
                    "workflow": "security/build-workflows/.github/workflows/release-provenance.yml",
                }},
            },
        }])
        completed = subprocess.CompletedProcess(args=[], returncode=0, stdout=output, stderr="")
        with patch("scanner.attestation.TRUSTED_SIGNERS_FILE", policy), patch(
            "scanner.attestation.shutil.which", return_value="/usr/bin/gh"
        ), patch("scanner.attestation.subprocess.run", return_value=completed) as run:
            result = verify_attestation(
                self.path, repo="owner/repo", source_ref="refs/tags/v1"
            )

        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["expected_source_ref"], "refs/heads/release-build")
        command = run.call_args.args[0]
        self.assertNotIn("--signer-repo", command)
        self.assertIn("--signer-workflow", command)
        self.assertIn("refs/heads/release-build", command)
        self.assertIn(
            "security/build-workflows/.github/workflows/release-provenance.yml",
            command,
        )

    def test_invalid_external_signer_policy_fails_closed(self):
        policy = Path(self.tmp.name) / "trusted-signers-invalid.json"
        policy.write_text(json.dumps({
            "schema_version": 1,
            "repositories": {
                "owner/repo": [{
                    "repository": "security/build-workflows",
                    "workflow": "../untrusted.yml",
                }]
            },
        }), encoding="utf-8")
        with patch("scanner.attestation.TRUSTED_SIGNERS_FILE", policy), patch(
            "scanner.attestation.shutil.which", return_value="/usr/bin/gh"
        ), patch("scanner.attestation.subprocess.run") as run:
            result = verify_attestation(
                self.path, repo="owner/repo", source_ref="refs/tags/v1"
            )
        self.assertEqual(result["status"], "policy_error")
        run.assert_not_called()

    def test_dot_segment_signer_repository_fails_closed(self):
        policy = Path(self.tmp.name) / "trusted-signers-dot-segment.json"
        policy.write_text(json.dumps({
            "schema_version": 1,
            "repositories": {
                "owner/repo": [{
                    "repository": "../security",
                    "workflow": ".github/workflows/release.yml",
                }]
            },
        }), encoding="utf-8")
        with patch("scanner.attestation.TRUSTED_SIGNERS_FILE", policy), patch(
            "scanner.attestation.shutil.which", return_value="/usr/bin/gh"
        ), patch("scanner.attestation.subprocess.run") as run:
            result = verify_attestation(
                self.path, repo="owner/repo", source_ref="refs/tags/v1"
            )
        self.assertEqual(result["status"], "policy_error")
        run.assert_not_called()

    def test_attestation_record_limit_is_shared_across_trusted_signers(self):
        policy = Path(self.tmp.name) / "trusted-signers-multiple.json"
        policy.write_text(json.dumps({
            "schema_version": 1,
            "repositories": {
                "owner/repo": [
                    {
                        "repository": "security/first",
                        "workflow": ".github/workflows/first.yml",
                    },
                    {
                        "repository": "security/second",
                        "workflow": ".github/workflows/second.yml",
                    },
                ]
            },
        }), encoding="utf-8")
        verified_output = json.dumps([{
            "verificationResult": {
                "statement": {
                    "subject": [{"digest": {"sha256": self.digest}}],
                },
                "signature": {"certificate": {
                    "sourceRepositoryIdentifier": "123",
                    "sourceRepository": "owner/repo",
                    "sourceRepositoryRef": "refs/tags/v1",
                    "workflow": "security/second/.github/workflows/second.yml",
                }},
            },
        }])
        results = [
            subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="no bundle"),
            subprocess.CompletedProcess(args=[], returncode=0, stdout=verified_output, stderr=""),
        ]
        with patch("scanner.attestation.TRUSTED_SIGNERS_FILE", policy), patch(
            "scanner.attestation.shutil.which", return_value="/usr/bin/gh"
        ), patch("scanner.attestation.subprocess.run", side_effect=results) as run:
            result = verify_attestation(
                self.path, repo="owner/repo", source_ref="refs/tags/v1"
            )

        self.assertEqual(result["status"], "verified")
        limits = [
            call.args[0][call.args[0].index("--limit") + 1]
            for call in run.call_args_list
        ]
        self.assertEqual(limits, ["4", "1"])
        self.assertEqual(sum(int(limit) for limit in limits), 5)

    def test_invalid_configured_source_ref_fails_closed(self):
        for invalid_ref in (
            "refs/heads/../other", "refs/heads/release*", "refs/heads/release.lock/subpath", "refs/tags/",
            "main", "refs/heads/release\\branch",
        ):
            policy = Path(self.tmp.name) / "trusted-signers-invalid-ref.json"
            policy.write_text(json.dumps({
                "schema_version": 1,
                "repositories": {
                    "owner/repo": [{
                        "repository": "security/build-workflows",
                        "workflow": ".github/workflows/release.yml",
                        "source_ref": invalid_ref,
                    }]
                },
            }), encoding="utf-8")
            with patch("scanner.attestation.TRUSTED_SIGNERS_FILE", policy), patch(
                "scanner.attestation.shutil.which", return_value="/usr/bin/gh"
            ), patch("scanner.attestation.subprocess.run") as run:
                result = verify_attestation(
                    self.path, repo="owner/repo", source_ref="refs/tags/v1"
                )
            self.assertEqual(result["status"], "policy_error", invalid_ref)
            run.assert_not_called()

    @patch("scanner.attestation.shutil.which", return_value="/usr/bin/gh")
    @patch("scanner.attestation.subprocess.run", side_effect=subprocess.TimeoutExpired("gh", 90))
    def test_timeout_is_incomplete(self, _run, _which):
        result = verify_attestation(self.path, repo="owner/repo", source_ref="refs/tags/v1")
        self.assertEqual(result["status"], "timeout")


if __name__ == "__main__":
    unittest.main()
