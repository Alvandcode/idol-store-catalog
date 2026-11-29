import json
import tempfile
import unittest
from pathlib import Path

from scanner import models
from scanner.false_positives import FalsePositiveRegistry


class ReportModelTest(unittest.TestCase):
    def test_assessment_states_are_neutral_and_non_blocking(self):
        self.assertEqual(
            set(models.APP_STATUSES),
            {"ASSESSED", "INCOMPLETE", "NOT_SCANNED", "SCAN_ERROR"},
        )
        self.assertNotIn("DANGEROUS", models.APP_STATUSES)
        self.assertNotIn("SAFE", models.APP_STATUSES)
        self.assertNotIn("dangerous", models.V1_ALIASES.values())

    def test_legacy_alias_is_warning_when_findings_exist(self):
        self.assertEqual(models.v1_status("ASSESSED", has_findings=True), "warning")
        self.assertEqual(models.v1_status("ASSESSED"), "no_detection")
        self.assertEqual(models.v1_status("INCOMPLETE"), "incomplete")

    def test_false_positive_registry_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fp.json"
            path.write_text(json.dumps({
                "reviews": {
                    "0123456789abcdef": {"reviewer": "alvandcode", "decision": "false_positive"}
                }
            }), encoding="utf-8")
            registry = FalsePositiveRegistry(path)
            hit = registry.lookup("0123456789abcdef0000000000000000000000000000000000000000000000000")
            self.assertIsNotNone(hit)
            self.assertEqual(hit["decision"], "false_positive")
            self.assertIsNone(registry.lookup("ffffffff" + "0" * 56))

    def test_registry_tolerates_missing_file(self):
        registry = FalsePositiveRegistry(Path(tempfile.gettempdir()) / "definitely-missing-fp.json")
        self.assertIsNone(registry.lookup("0" * 64))


if __name__ == "__main__":
    unittest.main()
