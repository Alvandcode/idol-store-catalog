import unittest

from scanner.risk_engine import _collect_findings, evaluate


def clean_source(**overrides):
    source = {
        "clamav": {"status": "no_detection", "available": True, "detections": []},
        "dependency": {"status": "no_known_vulnerabilities", "available": True, "vulnerabilities": []},
        "yara": {"status": "no_detection", "available": True, "detections": []},
        "semgrep": {"status": "no_findings", "available": True, "findings": []},
        "gitleaks": {"status": "no_findings", "available": True, "findings": []},
    }
    source.update(overrides)
    return source


def clean_asset(**overrides):
    asset = {
        "name": "app.apk",
        "status": "no_detection",
        "integrity_verified": True,
        "binary": {"status": "inspected", "flags": [], "apk_signature": "verified",
                   "android_analysis": {"status": "inspected", "available": True, "findings": []}},
        "clamav": {"status": "no_detection", "available": True, "detections": []},
        "yara": {"status": "no_detection", "available": True, "detections": []},
        "attestation": {"status": "verified", "available": True},
    }
    asset.update(overrides)
    return asset


class TrustScoreTests(unittest.TestCase):
    def evaluate_clean(self, **kwargs):
        return evaluate(
            source_scan=clean_source(),
            scanned_assets=[clean_asset()],
            had_release=True,
            release_asset_count=1,
            **kwargs,
        )

    def test_complete_clean_assessment_scores_100(self):
        result = self.evaluate_clean()
        self.assertEqual(result["trust_percent"], 100)
        self.assertEqual(result["coverage_percent"], 100)
        self.assertEqual(result["assessment_status"], "ASSESSED")
        self.assertEqual(result["findings"], [])

    def test_missing_engine_reduces_coverage_and_never_claims_safe(self):
        source = clean_source()
        source.pop("yara")
        result = evaluate(
            source_scan=source, scanned_assets=[clean_asset()],
            had_release=True, release_asset_count=1,
        )
        self.assertEqual(result["coverage_percent"], 90)
        self.assertLess(result["trust_percent"], 100)
        self.assertEqual(result["assessment_status"], "INCOMPLETE")

    def test_unavailable_engine_is_not_counted_as_complete(self):
        source = clean_source()
        source["clamav"] = {"status": "no_detection", "available": False}
        result = evaluate(
            source_scan=source, scanned_assets=[clean_asset()],
            had_release=True, release_asset_count=1,
        )
        self.assertLess(result["coverage_percent"], 100)
        self.assertGreaterEqual(result["trust_percent"], 1)

    def test_skipped_asset_reduces_coverage_but_still_returns_percentage(self):
        result = evaluate(
            source_scan=clean_source(), scanned_assets=[],
            skipped_assets=[{"name": "notes.txt", "reason": "unsupported_file_type"}],
            had_release=True, release_asset_count=1,
        )
        self.assertEqual(result["coverage_percent"], 50)
        self.assertEqual(result["trust_percent"], 50)
        self.assertEqual(result["assessment_status"], "INCOMPLETE")

    def test_missing_artifact_attestation_reduces_coverage(self):
        asset = clean_asset()
        asset.pop("attestation")
        result = evaluate(
            source_scan=clean_source(), scanned_assets=[asset],
            had_release=True, release_asset_count=1,
        )
        self.assertEqual(result["coverage_percent"], 95)
        self.assertTrue(any("artifact_attestation" in gap for gap in result["coverage_gaps"]))

    def test_zero_penalty_android_capabilities_are_not_trust_findings(self):
        asset = clean_asset()
        asset["binary"]["android_analysis"]["findings"] = [{
            "category": "native_code_loading",
            "severity": "informational",
            "penalty": 0,
            "evidence": ["System.loadLibrary"],
        }]
        findings = _collect_findings(clean_source(), [asset])
        self.assertEqual(findings, [])

    def test_nested_archive_metadata_does_not_reduce_trust(self):
        asset = clean_asset()
        asset["binary"]["flags"] = ["nested_archive_present", "future_metadata_flag"]
        findings = _collect_findings(clean_source(), [asset])
        self.assertEqual(findings, [])

    def test_unverified_artifact_attestation_reduces_coverage_not_trust_as_threat_evidence(self):
        asset = clean_asset(attestation={"status": "unverified", "available": True,
                                         "reason": "no verified record"})
        result = evaluate(
            source_scan=clean_source(), scanned_assets=[asset],
            had_release=True, release_asset_count=1,
        )
        self.assertEqual(result["trust_percent"], 95)
        self.assertFalse(any(f["engine"] == "artifact-attestation" for f in result["findings"]))
        self.assertTrue(any("artifact_attestation" in gap for gap in result["coverage_gaps"]))

    def test_clamav_detection_is_evidence_not_install_block(self):
        source = clean_source(clamav={
            "status": "detection", "available": True,
            "detections": [{"signature": "Eicar-Test"}],
        })
        result = evaluate(
            source_scan=source, scanned_assets=[clean_asset()],
            had_release=True, release_asset_count=1,
        )
        self.assertEqual(result["trust_percent"], 10)
        self.assertEqual(result["risk_level"], "critical")
        self.assertEqual(result["assessment_status"], "ASSESSED")
        self.assertNotIn("blocking_evidence", result)

    def test_critical_yara_detection_reduces_score(self):
        asset = clean_asset(yara={
            "status": "detection", "available": True,
            "detections": [{"rule": "critical_rule", "severity": "critical"}],
        })
        result = evaluate(
            source_scan=clean_source(), scanned_assets=[asset],
            had_release=True, release_asset_count=1,
        )
        self.assertEqual(result["trust_percent"], 20)
        self.assertEqual(result["risk_level"], "critical")

    def test_dependency_vulnerability_penalty(self):
        source = clean_source(dependency={
            "status": "vulnerabilities_found", "available": True,
            "vulnerabilities": [{"id": "GHSA-test", "severity": "high"}],
        })
        result = evaluate(
            source_scan=source, scanned_assets=[clean_asset()],
            had_release=True, release_asset_count=1,
        )
        self.assertEqual(result["trust_percent"], 75)
        self.assertTrue(any(f["engine"] == "osv-scanner" for f in result["findings"]))

    def test_integrity_mismatch_invalidates_all_asset_coverage(self):
        asset = clean_asset(integrity_verified=False)
        result = evaluate(
            source_scan=clean_source(), scanned_assets=[asset],
            had_release=True, release_asset_count=1,
        )
        self.assertEqual(result["coverage_percent"], 50)
        self.assertIn("asset:app.apk:integrity_not_verified", result["coverage_gaps"])

    def test_scan_error_still_returns_a_numeric_percentage(self):
        result = evaluate(
            source_scan={}, scanned_assets=[], had_release=True,
            technical_error="network failed", release_asset_count=1,
        )
        self.assertEqual(result["assessment_status"], "SCAN_ERROR")
        self.assertGreaterEqual(result["trust_percent"], 1)
        self.assertLessEqual(result["trust_percent"], 100)
        self.assertLess(result["trust_percent"], 100)

    def test_no_release_returns_one_percent_and_zero_coverage(self):
        result = evaluate(source_scan={}, scanned_assets=[], had_release=False)
        self.assertEqual(result["trust_percent"], 1)
        self.assertEqual(result["coverage_percent"], 0)
        self.assertEqual(result["assessment_status"], "NOT_SCANNED")

    def test_invalid_apk_signature_is_a_penalty(self):
        asset = clean_asset(binary={
            "status": "inspected", "flags": ["apk_signature_invalid"],
            "apk_signature": "invalid",
            "android_analysis": {"status": "inspected", "available": True, "findings": []},
        })
        result = evaluate(
            source_scan=clean_source(), scanned_assets=[asset],
            had_release=True, release_asset_count=1,
        )
        self.assertEqual(result["trust_percent"], 55)
        self.assertEqual(result["risk_level"], "high")

    def test_missing_android_static_analysis_reduces_coverage(self):
        asset = clean_asset(binary={"status": "inspected", "flags": [], "apk_signature": "verified"})
        result = evaluate(source_scan=clean_source(), scanned_assets=[asset],
                          had_release=True, release_asset_count=1)
        self.assertEqual(result["coverage_percent"], 94)
        self.assertTrue(any("android_static_analysis" in gap for gap in result["coverage_gaps"]))

    def test_identical_android_findings_across_abi_apks_are_counted_once(self):
        finding = {
            "category": "process_execution",
            "severity": "high",
            "penalty": 10,
            "evidence": ["ProcessBuilder"],
        }
        assets = []
        for abi in ("arm64-v8a", "armeabi-v7a", "x86", "x86_64", "universal"):
            asset = clean_asset(name=f"app-{abi}.apk")
            asset["binary"]["android_analysis"]["findings"] = [finding]
            assets.append(asset)

        result = evaluate(
            source_scan=clean_source(),
            scanned_assets=assets,
            had_release=True,
            release_asset_count=len(assets),
        )
        self.assertEqual(result["trust_percent"], 90)
        android_findings = [
            item for item in result["findings"]
            if item["engine"] == "android-static-analysis"
        ]
        self.assertEqual(len(android_findings), 1)
        self.assertEqual(result["penalty_points"], 10)

    def test_reordered_android_evidence_and_duplicate_signer_flag_count_once(self):
        assets = []
        for index in range(5):
            asset = clean_asset(name=f"app-{index}.apk")
            asset["binary"]["flags"] = ["apk_signer_not_enrolled"]
            asset["binary"]["android_analysis"]["findings"] = [{
                "category": "exported_unprotected_components",
                "severity": "medium",
                "penalty": 12,
                "evidence": ["com.example.MainActivity", "com.example.BootReceiver"]
                    if index % 2 == 0 else ["com.example.BootReceiver", "com.example.MainActivity"],
            }]
            assets.append(asset)
        result = evaluate(source_scan=clean_source(), scanned_assets=assets,
                          had_release=True, release_asset_count=len(assets))
        self.assertEqual(result["penalty_points"], 16)
        self.assertEqual(len([f for f in result["findings"]
                              if f["engine"] == "android-static-analysis"]), 1)
        self.assertEqual(len([f for f in result["findings"]
                              if f["engine"] == "binary-inspection"]), 1)

    def test_android_static_finding_reduces_trust_score(self):
        asset = clean_asset(binary={"status": "inspected", "flags": [], "apk_signature": "verified",
            "android_analysis": {"status": "inspected", "available": True, "findings": [
                {"category": "dynamic_code_loading", "severity": "high", "penalty": 12,
                 "evidence": ["DexClassLoader"]}]}})
        result = evaluate(source_scan=clean_source(), scanned_assets=[asset],
                          had_release=True, release_asset_count=1)
        self.assertEqual(result["trust_percent"], 88)
        self.assertTrue(any(f["engine"] == "android-static-analysis" for f in result["findings"]))


if __name__ == "__main__":
    unittest.main()
