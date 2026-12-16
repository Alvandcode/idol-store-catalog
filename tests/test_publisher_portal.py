import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PORTAL = ROOT / "publisher_intake" / "site" / "index.html"
WORKER = ROOT / "publisher_intake" / "worker.js"
CONFIG = ROOT / "publisher_intake" / "site" / "config.js"

class PublisherPortalTests(unittest.TestCase):
    def test_portal_has_required_submission_controls(self):
        html = PORTAL.read_text(encoding="utf-8")
        for marker in ('id="form"', 'id="repo"', 'id="authorized"', 'id="review"', 'type="submit"'):
            self.assertIn(marker, html)
        self.assertIn("PUBLISHER_INTAKE_CONFIG", html)
        self.assertIn("noopener noreferrer", html)
        self.assertNotIn("fonts.googleapis.com", html)
        self.assertNotIn("fonts.gstatic.com", html)

    def test_portal_does_not_contain_credentials(self):
        combined = PORTAL.read_text(encoding="utf-8") + CONFIG.read_text(encoding="utf-8")
        self.assertNotIn("GITHUB_TOKEN", combined)
        self.assertNotIn("ghp_", combined)

    def test_worker_enforces_origin_and_rate_limit(self):
        worker = WORKER.read_text(encoding="utf-8")
        self.assertIn("origin!==env.PORTAL_ORIGIN", worker)
        self.assertIn("env.PUBLISHER_LIMITER.limit({key:ip})", worker)
        self.assertIn('"rate_limiter_unavailable"', worker)
        self.assertIn('"access-control-allow-methods":"POST, OPTIONS"', worker)

    def test_worker_checks_body_size_and_normalizes_repository(self):
        worker = WORKER.read_text(encoding="utf-8")
        self.assertIn("new TextEncoder().encode(raw).length>4096", worker)
        self.assertIn('replace(/\\.git$/i,"")', worker)
        self.assertIn("repository.toLowerCase()===env.CATALOG_REPO.toLowerCase()", worker)
        self.assertIn('.join("\\n")', worker)

if __name__ == "__main__":
    unittest.main()
