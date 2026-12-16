"""Verify release APK bytes, package identity, signer baseline and provenance; never execute APKs."""
from __future__ import annotations
import hashlib,json,os,re,subprocess,tempfile,urllib.parse,urllib.request
from pathlib import Path
from scanner.attestation import verify_attestation,_trusted_signers
from scanner.trusted_apk_signers import evaluate_trusted_apk_signer

API="https://api.github.com"
MAX_APK_BYTES=200*1024*1024
MAX_APKS=8

def _api(path,token):
    headers={"Accept":"application/vnd.github+json","User-Agent":"IdolStore-APK-Provenance/1.0","X-GitHub-Api-Version":"2022-11-28"}
    if token: headers["Authorization"]="Bearer "+token
    req=urllib.request.Request(API+path,headers=headers)
    with urllib.request.urlopen(req,timeout=25) as response: return json.loads(response.read().decode("utf-8"))

def _download(url,token,dest,expected_size):
    if expected_size<=0 or expected_size>MAX_APK_BYTES: raise ValueError("APK size is outside the allowed inspection limit")
    req=urllib.request.Request(url,headers={"User-Agent":"IdolStore-APK-Provenance/1.0","Accept":"application/octet-stream"})
    digest=hashlib.sha256(); total=0
    with urllib.request.urlopen(req,timeout=90) as response, open(dest,"wb") as out:
        while True:
            chunk=response.read(1024*1024)
            if not chunk: break
            total+=len(chunk)
            if total>MAX_APK_BYTES: raise ValueError("APK exceeded the download size limit")
            digest.update(chunk); out.write(chunk)
    if total!=expected_size: raise ValueError("downloaded APK size does not match GitHub asset metadata")
    return digest.hexdigest()

def _run(args):
    try:
        p=subprocess.run(args,capture_output=True,text=True,timeout=120,check=False,shell=False)
        return p.returncode,p.stdout or "",p.stderr or ""
    except (OSError,subprocess.TimeoutExpired) as exc:
        return None,"",type(exc).__name__

def _inspect(path):
    code,out,err=_run(["apksigner","verify","--verbose","--print-certs",str(path)])
    if code is None: signature="unavailable"; signers=[]
    elif code!=0: signature="invalid"; signers=[]
    else:
        signature="verified"; signers=[]
        for line in out.splitlines():
            m=re.search(r"Signer #(\d+) certificate SHA-256 digest:\s*([0-9a-fA-F:]+)",line)
            if m:
                digest=m.group(2).replace(":","").lower()
                if len(digest)==64: signers.append({"signer_index":m.group(1),"certificate_sha256":digest})
    code2,badging,err2=_run(["aapt","dump","badging",str(path)])
    m=re.search(r"^package: name='([^']+)'",badging,re.M) if code2==0 else None
    return {"signature":signature,"signers":signers,"package_name":m.group(1) if m else None,
            "tool_errors":[x for x in (err,err2 if code2 is None else "") if x]}

def audit_release_apks(repository,source_package_ids,token=None):
    owner,name=repository.split("/",1)
    releases=_api("/repos/"+urllib.parse.quote(owner)+"/"+urllib.parse.quote(name)+"/releases?per_page=10",token)
    release=next((r for r in releases if not r.get("draft") and not r.get("prerelease") and
                  any(str(a.get("name","")).lower().endswith(".apk") for a in r.get("assets",[]))),None)
    if not release: return {"status":"missing","repository":repository,"assets":[],"reason":"No APK asset in the latest ten stable releases."}
    tag=str(release.get("tag_name") or "")
    all_apk_assets=[a for a in release.get("assets",[]) if str(a.get("name","")).lower().endswith(".apk")]
    apk_assets=all_apk_assets[:MAX_APKS]
    truncated_assets=max(0,len(all_apk_assets)-MAX_APKS)
    if not apk_assets: return {"status":"missing","repository":repository,"assets":[]}
    trusted_signers,signer_policy_error=_trusted_signers(repository)
    asset_results=[]
    for asset in apk_assets:
        item={"name":asset.get("name"),"size_bytes":asset.get("size"),"tag":tag}
        try:
            with tempfile.TemporaryDirectory(prefix="idol-apk-review-") as temp:
                path=Path(temp)/"publisher.apk"
                digest=_download(asset.get("browser_download_url",""),token,path,int(asset.get("size") or 0))
                inspected=_inspect(path)
                item.update({"sha256":digest,"signature":inspected["signature"],"package_name":inspected["package_name"],"signers":inspected["signers"]})
                item["package_matches_source"]=bool(inspected["package_name"] and inspected["package_name"] in source_package_ids)
                signer=evaluate_trusted_apk_signer(repo=repository,package_name=inspected["package_name"],
                    binary={"apk_signature":inspected["signature"],"apk_signers":inspected["signers"]})
                item["signer_baseline"]=signer.get("status")
                if signer_policy_error: item["signer_policy_error"]=signer_policy_error
                if trusted_signers and tag:
                    item["attestation"]=verify_attestation(path,repo=repository,source_ref="refs/tags/"+tag)
                else:
                    item["attestation"]={"status":"not_enrolled","available":False,"reason":"No exact trusted attestation workflow is enrolled for this publisher."}
                item["status"]="verified" if (
                    item["signature"]=="verified" and item["package_matches_source"] and
                    item["signer_baseline"]=="match" and item["attestation"].get("status")=="verified"
                ) else "manual_review"
        except Exception as exc:
            item.update({"status":"error","reason":(str(exc) or type(exc).__name__)[:400]})
        asset_results.append(item)
    all_verified=bool(asset_results) and not truncated_assets and all(x.get("status")=="verified" for x in asset_results)
    return {"status":"verified" if all_verified else "manual_review","repository":repository,"release_tag":tag,
            "source_package_ids":source_package_ids,"assets":asset_results,
            "truncated_apk_asset_count":truncated_assets,
            "policy":{"exact_attestation_workflow_allowlist":bool(trusted_signers),"signer_policy_error":signer_policy_error,
                      "auto_admission_requires_all_assets_verified":True},
            "limitations":["APK signature validity proves integrity, not publisher identity by itself.",
              "The APK package ID must match the source Gradle application ID/namespace inventory.",
              "Automatic admission requires a manually reviewed signer fingerprint baseline and an exact trusted attestation workflow.",
              "A GitHub attestation establishes artifact provenance claims; it is not a reproducible-build equivalence proof."]}

def main():
    report=json.load(open("publisher-review-report.json",encoding="utf-8"))
    repository=report.get("repository","")
    if "/" not in repository or repository=="نامشخص":
        result={"status":"unavailable","reason":"Repository could not be identified."}
    else:
        try:
            result=audit_release_apks(repository,report.get("package_ids") or [],os.getenv("GITHUB_TOKEN"))
        except Exception as exc:
            result={"status":"error","repository":repository,"assets":[],"reason":(str(exc) or type(exc).__name__)[:500]}
    with open("publisher-apk-audit.json","w",encoding="utf-8") as f: json.dump(result,f,ensure_ascii=False,indent=2)
    lines=["","## بررسی رمزنگاری APK و تطبیق با سورس","نتیجه APK: "+str(result.get("status"))]
    for asset in result.get("assets",[]):
        lines.append("- "+str(asset.get("name"))+": signature="+str(asset.get("signature"))+", package="+str(asset.get("package_name"))+", source_match="+str(asset.get("package_matches_source"))+", signer="+str(asset.get("signer_baseline"))+", attestation="+str((asset.get("attestation") or {}).get("status"))+", result="+str(asset.get("status")))
        if asset.get("reason"): lines.append("  - "+asset["reason"])
    for limitation in result.get("limitations",[]): lines.append("- "+limitation)
    with open("publisher-review-report.md","a",encoding="utf-8") as f: f.write("\n".join(lines)+"\n")
    print(json.dumps(result,ensure_ascii=False)); return 0
if __name__=="__main__": raise SystemExit(main())
