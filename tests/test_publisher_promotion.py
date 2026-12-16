import unittest
from publisher_review.promote import admission_gate,build_catalog_entry

class PromotionTests(unittest.TestCase):
    def report(self):
        return {"decision":"eligible_for_catalog_review","repository":"acme/demo","name":"Demo",
                "description":"Demo app","license_spdx":"GPL-3.0","package_ids":["com.acme.demo"],
                "dependency_audit":{"status":"compatible","unknown_license_count":0,"incompatible_count":0}}
    def apk(self):
        return {"status":"verified","release_tag":"v1.0.0","assets":[{"status":"verified","package_name":"com.acme.demo","package_matches_source":True,"sha256":"a"*64}]}
    def test_all_evidence_required(self):
        self.assertTrue(admission_gate(self.report(),self.apk())[0])
        bad=self.apk(); bad["assets"][0]["signer_baseline"]="not_enrolled"
        bad["status"]="manual_review"
        self.assertFalse(admission_gate(self.report(),bad)[0])
    def test_dependency_unknown_blocks_admission(self):
        report=self.report(); report["dependency_audit"]["unknown_license_count"]=1
        self.assertFalse(admission_gate(report,self.apk())[0])
    def test_catalog_entry_is_derived_from_verified_evidence(self):
        entry=build_catalog_entry(self.report(),self.apk())
        self.assertEqual(entry["packageName"],"com.acme.demo")
        self.assertEqual(entry["packageNameSource"],"verified_apk_manifest_and_source")
        self.assertNotIn("apkSha256",entry)
        self.assertNotIn("releaseTag",entry)
if __name__=="__main__": unittest.main()
