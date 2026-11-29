import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scanner.engines import osv


class OSVEngineTest(unittest.TestCase):
    def test_no_package_sources_is_not_a_scanner_error(self):
        output = (
            "Scanning dir /tmp/source\n"
            "Not in a Git repository, ignoring .gitignores\n"
            "No package sources found, --help for usage information.\n"
        )
        with patch("scanner.engines.osv.run_tool", return_value={
            "available": True, "exit_code": 128, "output": output,
        }):
            with tempfile.TemporaryDirectory() as tmp:
                result = osv.scan(Path(tmp))
        self.assertEqual(result["status"], "no_manifests")
        self.assertTrue(result["available"])
        self.assertIn("no supported dependency manifests", result["no_manifests_reason"])

    def test_unrelated_nonzero_osv_exit_remains_an_error(self):
        with patch("scanner.engines.osv.run_tool", return_value={
            "available": True, "exit_code": 128, "output": "unexpected fatal error",
        }):
            with tempfile.TemporaryDirectory() as tmp:
                result = osv.scan(Path(tmp))
        self.assertEqual(result["status"], "scan_error")


if __name__ == "__main__":
    unittest.main()
