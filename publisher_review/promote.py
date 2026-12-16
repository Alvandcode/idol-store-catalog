"""Create a catalog-update PR only after maintainer approval and all evidence gates."""
from __future__ import annotations
import base64,json,os,urllib.error,urllib.parse,urllib.request

API="https://api.github.com"

def _request(method,path,token,payload=None):
    headers={"Accept":"application/vnd.github+json","Authorization":"Bearer "+token,
             "X-GitHub-Api-Version":"2022-11-28","User-Agent":"IdolStore-Catalog-Promotion"}
    data=json.dumps(payload).encode() if payload is not None else None
    if data is not None: headers["Content-Type"]="application/json"
    req=urllib.request.Request(API+path,data=data,headers=headers,method=method)
    try:
        with urllib.request.urlopen(req,timeout=25) as response:
            raw=response.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        body=exc.read().decode("utf-8","replace")[:1000]
        raise RuntimeError("GitHub API rejected catalog promotion: HTTP "+str(exc.code)+" "+body) from exc

def admission_gate(report,apk_report):
    if report.get("decision")!="eligible_for_catalog_review": return False,"publisher audit has blockers or manual-review findings"
    deps=report.get("dependency_audit") or {}
    if deps.get("status")!="compatible" or deps.get("unknown_license_count") or deps.get("incompatible_count"):
        return False,"dependency license evidence is incomplete or incompatible"
    if apk_report.get("status")!="verified": return False,"APK provenance and signer checks are not fully verified"
    assets=apk_report.get("assets") or []
    if not assets or any(a.get("status")!="verified" for a in assets): return False,"not every published APK asset passed verification"
    package_ids=report.get("package_ids") or []
    if len(package_ids)!=1: return False,"source must expose exactly one unambiguous application ID"
    if any(a.get("package_name")!=package_ids[0] or a.get("package_matches_source") is not True for a in assets):
        return False,"APK package identity does not exactly match source"
    return True,"all automated admission gates passed"

def build_catalog_entry(report,apk_report):
    owner,repo=report["repository"].split("/",1)
    package=(report.get("package_ids") or [None])[0]
    description=(report.get("description") or "").strip()
    if not description: description="Open-source Android application from "+owner+"/"+repo
    return {"id":package,"name":report.get("name") or repo,"developer":owner,"category":"ابزارها",
            "description":description,"descriptionEn":description,
            "iconUrl":"https://github.com/"+owner+".png",
            "packageName":package,"github":"https://github.com/"+owner+"/"+repo,
            "packageNameSource":"verified_apk_manifest_and_source",
}

def create_catalog_pr(report,apk_report,token,base_repo,issue_number,run_id):
    owner_repo=base_repo.split("/",1)
    catalog_owner,catalog_name=owner_repo
    entry=build_catalog_entry(report,apk_report)
    default_branch=_request("GET","/repos/"+base_repo,token).get("default_branch") or "main"
    apps_path="/repos/"+base_repo+"/contents/apps.json?ref="+urllib.parse.quote(default_branch)
    current=_request("GET",apps_path,token)
    apps_payload=json.loads(base64.b64decode(current["content"]).decode("utf-8"))
    apps=apps_payload.get("apps")
    if not isinstance(apps,list): raise RuntimeError("apps.json does not contain an apps array")
    for existing in apps:
        existing_github=str(existing.get("github") or "").strip().rstrip("/")
        if existing_github and not existing_github.lower().startswith(("https://","http://")):
            existing_github="https://github.com/"+existing_github
        if existing_github.lower()==entry["github"].lower():
            raise RuntimeError("repository is already present in apps.json")
        if existing.get("packageName")==entry["packageName"]:
            raise RuntimeError("package ID already exists in apps.json")
        if existing.get("id")==entry["id"]:
            raise RuntimeError("catalog ID already exists in apps.json")
    apps.append(entry)
    new_content=json.dumps(apps_payload,ensure_ascii=False,indent=2)+"\n"
    short=entry["id"].replace(".","-").lower()[:45]
    branch="automation/catalog-add-"+short+"-issue-"+str(issue_number)+"-"+str(run_id)
    ref=_request("GET","/repos/"+base_repo+"/git/ref/heads/"+urllib.parse.quote(default_branch,safe=""),token)
    _request("POST","/repos/"+base_repo+"/git/refs",token,{"ref":"refs/heads/"+branch,"sha":ref["object"]["sha"]})
    _request("PUT","/repos/"+base_repo+"/contents/apps.json",token,{
        "message":"catalog: add verified publisher app "+entry["id"],
        "content":base64.b64encode(new_content.encode()).decode(),
        "branch":branch,"sha":current["sha"]})
    pr=_request("POST","/repos/"+base_repo+"/pulls",token,{
        "title":"Catalog: add verified app "+entry["name"],
        "head":branch,"base":default_branch,
        "body":"## Automated catalog admission proposal\n\n"
          "This PR was generated after a maintainer applied the publisher-approved label and all automated gates passed.\n\n"
          "- Repository: "+entry["github"]+"\n"
          "- Package: "+entry["packageName"]+"\n"
          "- License: "+str(report.get("license_spdx"))+"\n"
          "- Release: "+str(apk_report.get("release_tag"))+"\n"
          "- APK SHA-256: "+", ".join(a.get("sha256","") for a in apk_report.get("assets",[]))+"\n"
          "- Submission issue: #"+str(issue_number)+"\n\n"
          "The PR is intentionally not auto-merged. Review catalog metadata and CI before merging."
    })
    return pr

def main():
    token=os.getenv("GITHUB_TOKEN","")
    if not token: raise SystemExit("GITHUB_TOKEN is required")
    if os.getenv("PUBLISHER_APPROVAL_LABEL")!="publisher-approved":
        raise SystemExit("publisher-approved label is required")
    report=json.load(open("publisher-review-report.json",encoding="utf-8"))
    apk=json.load(open("publisher-apk-audit.json",encoding="utf-8"))
    ok,reason=admission_gate(report,apk)
    if not ok:
        print("PROMOTION_BLOCKED: "+reason)
        return 2
    repo=os.getenv("GITHUB_REPOSITORY","")
    issue=os.getenv("ISSUE_NUMBER","")
    run=os.getenv("GITHUB_RUN_ID","")
    pr=create_catalog_pr(report,apk,token,repo,issue,run)
    try:
        _request("POST","/repos/"+repo+"/issues/"+str(issue)+"/comments",token,{"body":"Automated evidence gates passed. A catalog update pull request has been prepared: "+str(pr.get("html_url"))+"\n\nThe pull request is not merged; normal review and CI are still required."})
    except Exception as exc:
        print("WARNING: catalog PR was created but issue notification failed: "+str(exc)[:300])
    print(json.dumps({"status":"pull_request_created","number":pr.get("number"),"url":pr.get("html_url")},ensure_ascii=False))
    return 0
if __name__=="__main__": raise SystemExit(main())
