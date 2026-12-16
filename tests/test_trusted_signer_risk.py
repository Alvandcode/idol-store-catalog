import unittest

from scanner.risk_engine import evaluate


def clean_source():
    return {
        "clamav": {"status": "no_detection", "available": True, "detections": []},
        "dependency": {"status": "no_known_vulnerabilities", "available": True, "vulnerabilities": []},
        "yara": {"status": "no_detection", "available": True, "detections": []},
        "semgrep": {"status": "no_findings", "available": True, "findings": []},
        "gitleaks": {"status": "no_findings", "available": True, "findings": []},
    }


def clean_asset(flag):
    return {
        "name": "app.apk",
        "status": "no_detection",
        "integrity_verified": True,
        "binary": {"status": "inspected", "flags": [flag], "apk_signature": "verified",
                   "android_analysis": {"status": "inspected", "available": True, "findings": []}},
        "clamav": {"status": "no_detection", "available": True, "detections": []},
        "yara": {"status": "no_detection", "available": True, "detections": []},
        "attestation": {"status": "verified", "available": True},
    }


class TrustedSignerRiskTests(unittest.TestCase):
    def _result(self, flag):
        return evaluate(
            source_scan=clean_source(),
            scanned_assets=[clean_asset(flag)],
            had_release=True,
            release_asset_count=1,
        )

    def test_signer_baseline_mismatch_is_advisory_high_penalty(self):
        result = self._result("apk_signer_baseline_mismatch")
        self.assertEqual(result["trust_percent"], 70)
        self.assertEqual(result["risk_level"], "high")
        self.assertTrue(any("trusted signer baseline" in item["description"].lower()
                            for item in result["findings"]))

    def test_unenrolled_signer_baseline_is_low_penalty(self):
        result = self._result("apk_signer_not_enrolled")
        self.assertEqual(result["trust_percent"], 96)
        self.assertEqual(result["risk_level"], "low")

    def test_signer_baseline_does_not_create_an_install_block(self):
        result = self._result("apk_signer_baseline_mismatch")
        self.assertNotIn("blocking_evidence", result)


if __name__ == "__main__":
    unittest.main()
