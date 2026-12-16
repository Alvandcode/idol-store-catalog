import unittest
from publisher_review.apk_audit import _inspect

class ApkAuditTests(unittest.TestCase):
    def test_missing_tools_or_file_never_produces_verified_signature(self):
        result=_inspect("/path/that/does/not/exist.apk")
        self.assertIn(result["signature"],("unavailable","invalid"))
        self.assertIsNone(result["package_name"])
        self.assertEqual(result["signers"],[])

if __name__=="__main__": unittest.main()
