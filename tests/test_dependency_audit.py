import unittest
from publisher_review.dependency_audit import audit_dependencies, classify_license, _parse_lock

class DependencyAuditTests(unittest.TestCase):
    def test_gpl3_compatibility_classification(self):
        self.assertEqual(classify_license("MIT"),"compatible")
        self.assertEqual(classify_license("Apache-2.0"),"compatible")
        self.assertEqual(classify_license("MIT OR GPL-2.0-only"),"compatible")
        self.assertEqual(classify_license("GPL-2.0-only"),"incompatible")
        self.assertEqual(classify_license("LicenseRef-Proprietary"),"review")
        self.assertEqual(classify_license("GPL-2.0-only","MIT"),"incompatible")
        self.assertEqual(classify_license("MIT","MIT"),"compatible")
        self.assertEqual(classify_license("MIT AND GPL-2.0-only"),"incompatible")
        self.assertEqual(classify_license("MIT AND (GPL-2.0-only OR Apache-2.0)"),"review")
        self.assertEqual(classify_license("LGPL-2.1-only"),"review")
        self.assertEqual(classify_license("LGPL-2.1-or-later"),"compatible")
        self.assertEqual(classify_license("GPL-3.0"),"review")

    def test_package_lock_transitive_inventory(self):
        content='{"packages":{"":{"name":"demo"},"node_modules/a":{"version":"1.2.3"},"node_modules/@scope/b":{"version":"2.0.0"}}}'
        parsed=_parse_lock("package-lock.json",content)
        self.assertEqual({(x[1],x[2]) for x in parsed},{("a","1.2.3"),("@scope/b","2.0.0")})

    def test_cargo_lock_inventory(self):
        content='[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'
        self.assertEqual(_parse_lock("Cargo.lock",content)[0],("cargo","serde","1.0.0"))

    def test_unknown_dependency_license_requires_manual_review(self):
        paths=["package-lock.json"]
        result=audit_dependencies(paths,lambda _: '{"packages":{"node_modules/example":{"version":"1.0.0"}}}',resolver=lambda *args:None)
        self.assertEqual(result["status"],"manual_review")
        self.assertEqual(result["unknown_license_count"],1)

    def test_unlocked_requirements_never_claims_transitive_completeness(self):
        result=audit_dependencies(["requirements.txt"],lambda _: "requests==2.31.0\n",resolver=lambda *args:"Apache-2.0",project_license="GPL-3.0")
        self.assertEqual(result["status"],"manual_review")
        self.assertEqual(result["partial_dependency_sources"],["requirements.txt"])

    def test_no_lockfile_never_passes(self):
        result=audit_dependencies(["README.md"],lambda _: "")
        self.assertEqual(result["status"],"manual_review")
        self.assertEqual(result["dependency_count"],0)
        self.assertTrue(result["limitations"])
        self.assertIn("No supported dependency lockfile",result["limitations"][0])

if __name__=="__main__": unittest.main()
