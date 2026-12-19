import sys
import tempfile
import types
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree

from scanner.engines.android_static import analyze_apk


class FakeAPK:
    last_skip_analysis = None

    def __init__(self, path, skip_analysis=False):
        self.path = path
        FakeAPK.last_skip_analysis = skip_analysis

    def is_valid_APK(self):
        return True

    def get_android_manifest_xml(self):
        return ElementTree.fromstring(
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
            '<application android:debuggable="true" android:usesCleartextTraffic="true">'
            '<activity android:name="MainActivity" android:exported="true" />'
            '</application></manifest>'
        )

    def get_permissions(self):
        return ["android.permission.READ_SMS", "android.permission.ACCESS_FINE_LOCATION"]

    def get_activities(self):
        return ["MainActivity"]

    def get_services(self):
        return []

    def get_receivers(self):
        return []

    def get_providers(self):
        return []

    def get_package(self):
        return "example.test"

    def get_androidversion_name(self):
        return "1.0"

    def get_androidversion_code(self):
        return "1"

    def get_all_dex(self):
        return iter([b"fake dex"])


class FakeDEX:
    def __init__(self, data):
        self.data = data

    def get_strings(self):
        return [
            "Ldalvik/system/DexClassLoader;",
            "https://evil.example.com/update.apk",
            "198.51.100.10",
            "Landroid/telephony/SmsManager;",
        ]


def fake_androguard_modules():
    androguard = types.ModuleType("androguard")
    core = types.ModuleType("androguard.core")
    apk_module = types.ModuleType("androguard.core.apk")
    dex_module = types.ModuleType("androguard.core.dex")
    apk_module.APK = FakeAPK
    dex_module.DEX = FakeDEX
    androguard.core = core
    core.apk = apk_module
    core.dex = dex_module
    return {
        "androguard": androguard,
        "androguard.core": core,
        "androguard.core.apk": apk_module,
        "androguard.core.dex": dex_module,
    }


class AndroidStaticAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.apk_path = Path(self.tmp.name) / "test.apk"
        with zipfile.ZipFile(self.apk_path, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"binary manifest placeholder")
            archive.writestr("classes.dex", b"fake dex")

    def test_extracts_permissions_components_and_dex_indicators(self):
        with patch.dict(sys.modules, fake_androguard_modules()):
            result = analyze_apk(self.apk_path)
        self.assertEqual(result["status"], "inspected")
        self.assertFalse(FakeAPK.last_skip_analysis, "manifest parsing must not be disabled")
        self.assertEqual(result["manifest"]["package_name"], "example.test")
        self.assertTrue(any("READ_SMS" in p["permission"] for p in result["manifest"]["sensitive_permissions"]))
        self.assertEqual(result["manifest"]["exported_unprotected_components"], ["MainActivity"])
        categories = {item["category"] for item in result["dex"]["indicators"]}
        self.assertIn("dynamic_code_loading", categories)
        self.assertIn("sms_access", categories)
        self.assertIn("evil.example.com", result["dex"]["domains"])
        self.assertIn("198.51.100.10", result["dex"]["ip_addresses"])
        finding_categories = {item["category"] for item in result["findings"]}
        self.assertNotIn("sensitive_permission", finding_categories)
        self.assertNotIn("sensitive_permission_combination", finding_categories)
        self.assertIn("debuggable_application", finding_categories)
        self.assertIn("cleartext_traffic_allowed", finding_categories)

    def test_apk_with_more_than_five_thousand_entries_remains_analyzable(self):
        path = Path(self.tmp.name) / "many-entries.apk"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
            archive.writestr("classes.dex", b"dex")
            for index in range(5_001):
                archive.writestr(f"assets/item-{index}.dat", b"x")
        with patch.dict(sys.modules, fake_androguard_modules()):
            result = analyze_apk(path)
        self.assertEqual(result["status"], "inspected")
        self.assertFalse(FakeAPK.last_skip_analysis)

    def test_excessive_dex_count_from_generator_is_bounded(self):
        with patch.dict(sys.modules, fake_androguard_modules()):
            with patch.object(FakeAPK, "get_all_dex", lambda self: (b"dex" for _ in range(33))):
                result = analyze_apk(self.apk_path)
        self.assertEqual(result["status"], "scan_error")
        self.assertIn("DEX file count exceeds limit", result["error"])

    def test_non_apk_zip_is_not_applicable(self):
        path = Path(self.tmp.name) / "ordinary.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("readme.txt", "hello")
        result = analyze_apk(path)
        self.assertEqual(result["status"], "not_applicable")

    def test_excessive_dex_count_is_reported_as_scan_error(self):
        path = Path(self.tmp.name) / "many-dex.apk"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
            for index in range(1, 34):
                name = "classes.dex" if index == 1 else f"classes{index}.dex"
                archive.writestr(name, b"dex")
        result = analyze_apk(path)
        self.assertEqual(result["status"], "scan_error")
        self.assertIn("DEX file count exceeds limit", result["error"])


if __name__ == "__main__":
    unittest.main()
