import unittest

from scripts.sync_package_names import sync_catalog
from scanner import REPORT_SCHEMA_VERSION, SCANNER_VERSION


def report(results):
    return {
        "schemaVersion": REPORT_SCHEMA_VERSION,
        "scannerVersion": SCANNER_VERSION,
        "results": results,
    }


class SyncPackageNamesTests(unittest.TestCase):
    def test_backfills_missing_and_corrects_stale_values(self):
        catalog = {"apps": [
            {"id": "missing", "name": "Missing"},
            {"id": "stale", "name": "Stale", "packageName": "org.wrong.id"},
        ]}
        payload = report([
            {"id": "missing", "package_identity": {"status": "verified", "package_name": "org.example.missing", "source": "release_apk_android_manifest"}},
            {"id": "stale", "package_identity": {"status": "verified", "package_name": "org.example.correct", "source": "release_apk_android_manifest"}},
        ])
        result = sync_catalog(catalog, payload)
        self.assertEqual(len(result["updated"]), 2)
        self.assertEqual(catalog["apps"][0]["packageName"], "org.example.missing")
        self.assertEqual(catalog["apps"][1]["packageName"], "org.example.correct")
        self.assertEqual(catalog["apps"][0]["packageNameSource"], "release_apk_android_manifest")

    def test_never_guesses_or_overwrites_without_verified_evidence(self):
        catalog = {"apps": [{"id": "x", "packageName": "org.old.value"}]}
        payload = report([{"id": "x", "package_identity": {"status": "incomplete", "package_name": None}}])
        result = sync_catalog(catalog, payload)
        self.assertEqual(result["updated"], [])
        self.assertEqual(catalog["apps"][0]["packageName"], "org.old.value")

    def test_duplicate_verified_ids_are_skipped(self):
        catalog = {"apps": [{"id": "a"}, {"id": "b"}]}
        payload = report([
            {"id": "a", "package_identity": {"status": "verified", "package_name": "org.example.same"}},
            {"id": "b", "package_identity": {"status": "verified", "package_name": "org.example.same"}},
        ])
        result = sync_catalog(catalog, payload)
        self.assertEqual(result["updated"], [])
        self.assertEqual(len(result["skipped"]), 2)

    def test_unambiguous_source_identity_is_accepted(self):
        catalog = {"apps": [{"id": "source-only"}]}
        payload = report([{
            "id": "source-only",
            "package_identity": {"status": "verified_source", "package_name": "org.example.source"},
        }])
        result = sync_catalog(catalog, payload)
        self.assertEqual(len(result["updated"]), 1)
        self.assertEqual(catalog["apps"][0]["packageName"], "org.example.source")

    def test_old_schema_is_rejected(self):
        with self.assertRaises(ValueError):
            sync_catalog({"apps": []}, {"schemaVersion": 2, "scannerVersion": SCANNER_VERSION, "results": []})


if __name__ == "__main__":
    unittest.main()
