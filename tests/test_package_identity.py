import unittest

from scanner.package_identity import identify_package


def apk(name, package, digest="a" * 64):
    return {
        "name": name,
        "integrity_verified": True,
        "sha256": digest,
        "binary": {
            "android_analysis": {
                "status": "inspected",
                "manifest": {"package_name": package},
            }
        },
    }


class PackageIdentityTests(unittest.TestCase):
    def test_extracts_single_verified_package(self):
        result = identify_package(
            [{"name": "universal.apk"}],
            [apk("universal.apk", "org.example.client")],
            "v1.2.3",
        )
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["package_name"], "org.example.client")
        self.assertEqual(result["release_tag"], "v1.2.3")

    def test_accepts_multiple_arch_apks_only_when_ids_match(self):
        result = identify_package(
            [{"name": "arm64.apk"}, {"name": "armv7.apk"}],
            [apk("arm64.apk", "org.example.client"), apk("armv7.apk", "org.example.client", "b" * 64)],
            "v1",
        )
        self.assertEqual(result["status"], "verified")
        self.assertEqual(len(result["assets"]), 2)

    def test_conflicting_apks_are_not_guessed(self):
        result = identify_package(
            [{"name": "arm64.apk"}, {"name": "armv7.apk"}],
            [apk("arm64.apk", "org.example.one"), apk("armv7.apk", "org.example.two")],
            "v1",
        )
        self.assertEqual(result["status"], "conflict")
        self.assertIsNone(result["package_name"])

    def test_unscanned_or_modified_apk_is_incomplete(self):
        item = apk("app.apk", "org.example.client")
        item["integrity_verified"] = False
        result = identify_package([{"name": "app.apk"}], [item], "v1")
        self.assertEqual(result["status"], "incomplete")
        self.assertIsNone(result["package_name"])

    def test_invalid_package_name_is_rejected(self):
        result = identify_package(
            [{"name": "app.apk"}], [apk("app.apk", "not a package")], "v1"
        )
        self.assertEqual(result["status"], "incomplete")
        self.assertIsNone(result["package_name"])

    def test_non_apk_release_has_no_package_identity(self):
        result = identify_package([{"name": "source.zip"}], [], "v1")
        self.assertEqual(result["status"], "not_found")


if __name__ == "__main__":
    unittest.main()
