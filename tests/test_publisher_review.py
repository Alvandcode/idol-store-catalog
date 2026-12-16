import unittest
from publisher_review.audit import audit_repository, parse_repository_url, render_markdown
class FakeGitHub:
    def get(self,path):
        if path=="/repos/acme/demo":
            return {"private":False,"default_branch":"main","description":"Demo","license":{"spdx_id":"MIT"}}
        if path.endswith("/git/trees/main?recursive=1"):
            return {"tree":[{"path":"README.md","type":"blob"},{"path":"LICENSE","type":"blob"},
              {"path":"app/src/main/AndroidManifest.xml","type":"blob"},{"path":"app/build.gradle.kts","type":"blob"},
              {"path":"app/src/main/java/MainActivity.kt","type":"blob"}]}
        if "/contents/app/build.gradle.kts?" in path:
            import base64
            return {"content":base64.b64encode(b'android { namespace = "com.acme.demo"; defaultConfig { applicationId = "com.acme.demo" } }').decode()}
        if path.endswith("/releases?per_page=10"): return [{"assets":[{"name":"demo.apk"}]}]
        raise AssertionError(path)
class Tests(unittest.TestCase):
    def test_url_validation(self):
        self.assertEqual(parse_repository_url("https://github.com/acme/demo"),("acme","demo"))
        for url in ("http://github.com/acme/demo","https://github.com.evil/acme/demo","https://github.com/acme"):
            with self.assertRaises(ValueError): parse_repository_url(url)
    def test_complete_repo_is_not_auto_published(self):
        r=audit_repository("https://github.com/acme/demo",FakeGitHub())
        self.assertEqual(r["decision"],"manual_evidence_review")
        self.assertFalse(r["automatic_publication"])
        self.assertEqual(r["package_ids"],["com.acme.demo"])
        self.assertEqual(r["release_apk_count"],1)
        self.assertEqual(r["dependency_audit"]["status"],"manual_review")
    def test_report_has_actionable_details(self):
        r=audit_repository("https://github.com/acme/demo",FakeGitHub())
        report=render_markdown(r)
        self.assertIn("گزارش خودکار",report)
        self.assertIn("بررسی نهایی کاتالوگ",report)
        self.assertIn("مجوز انتشار",report)
if __name__=="__main__": unittest.main()
