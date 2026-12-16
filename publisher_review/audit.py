"""Read-only GitHub repository intake audit; publisher code is never executed."""
from __future__ import annotations
import base64, json, os, re, sys, urllib.error, urllib.parse, urllib.request
from dataclasses import asdict, dataclass
API="https://api.github.com"
from .dependency_audit import audit_dependencies
URL_RE=re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")
PACKAGE_RE=re.compile(r"""(?:applicationId|namespace)\s*(?:=\s*)?["']([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+)["']""")
SOURCE_SUFFIXES=(".kt",".java",".swift",".m",".mm",".dart",".js",".ts",".py",".go",".rs",".cpp",".c",".h")
@dataclass
class Finding:
    code:str; status:str; title:str; detail:str; remediation:str
def parse_repository_url(value):
    match=URL_RE.fullmatch(value.strip())
    if not match: raise ValueError("لینک باید به شکل https://github.com/OWNER/REPOSITORY باشد.")
    owner,repo=match.groups()
    if repo in (".",".."): raise ValueError("نام مخزن معتبر نیست.")
    return owner,repo
class GitHub:
    def __init__(self,token=None): self.token=token
    def get(self,path):
        headers={"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28","User-Agent":"IdolStore-PublisherReview/1.0"}
        if self.token: headers["Authorization"]="Bearer "+self.token
        req=urllib.request.Request(API+path,headers=headers)
        try:
            with urllib.request.urlopen(req,timeout=20) as res: return json.loads(res.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code==404: raise ValueError("مخزن عمومی پیدا نشد یا دسترسی خواندن آن ممکن نیست.") from exc
            if exc.code in (403,429): raise RuntimeError("محدودیت نرخ GitHub؛ کمی بعد دوباره تلاش کنید.") from exc
            raise RuntimeError("GitHub API error: HTTP "+str(exc.code)) from exc
        except (urllib.error.URLError,TimeoutError) as exc: raise RuntimeError("ارتباط با GitHub برقرار نشد.") from exc
def audit_repository(repository_url,client=None):
    owner,repo=parse_repository_url(repository_url); client=client or GitHub(os.getenv("GITHUB_TOKEN"))
    prefix="/repos/"+urllib.parse.quote(owner)+"/"+urllib.parse.quote(repo)
    meta=client.get(prefix); findings=[]
    def add(code,status,title,detail,fix=""): findings.append(Finding(code,status,title,detail,fix))
    add("REPO_PUBLIC","blocking" if meta.get("private") else "pass","مخزن عمومی است" if not meta.get("private") else "مخزن خصوصی است",
        "GitHub امکان خواندن مخزن را فراهم کرد." if not meta.get("private") else "بررسی خودکار بدون دسترسی مجاز ممکن نیست.",
        "" if not meta.get("private") else "مخزن را عمومی کنید یا بعداً دسترسی امن و محدود تعریف کنید.")
    branch=meta.get("default_branch") or "main"
    tree=client.get(prefix+"/git/trees/"+urllib.parse.quote(branch)+"?recursive=1")
    paths=[x.get("path","") for x in tree.get("tree",[]) if x.get("type")=="blob"]
    tree_truncated=tree.get("truncated") is True
    add("SOURCE_TREE_COMPLETE","review" if tree_truncated else "pass","فهرست سورس کامل دریافت شد" if not tree_truncated else "فهرست سورس ناقص است",
        "GitHub تمام فایل‌های درخت مخزن را برگرداند." if not tree_truncated else "GitHub درخت مخزن را به دلیل محدودیت اندازه ناقص برگرداند.",
        "" if not tree_truncated else "ساختار مخزن را کوچک‌تر کنید یا مدارک کامل وابستگی‌ها و سورس را برای بررسی انسانی ارائه دهید.")
    readme=next((p for p in paths if p.lower() in ("readme.md","readme.rst","readme.txt")),None)
    add("README","pass" if readme else "blocking","README" if readme else "README پیدا نشد",
        "فایل معرفی: "+readme if readme else "در ریشه مخزن فایل معرفی شناخته‌شده پیدا نشد.",
        "" if readme else "README در ریشه مخزن اضافه کنید و هدف، امکانات و نصب را توضیح دهید.")
    lic=meta.get("license") or {}; spdx=lic.get("spdx_id") if isinstance(lic,dict) else None
    licfile=next((p for p in paths if re.match(r"(^|/)(license|licence)(\.|$)",p.lower())),None)
    licok=bool(spdx and spdx not in ("NOASSERTION","OTHER") and licfile)
    add("LICENSE","pass" if licok else "blocking","مجوز شناسایی شد" if licok else "مجوز ناقص یا نامشخص",
        f"SPDX: {spdx}; فایل: {licfile}" if licok else f"SPDX={spdx or 'نامشخص'}؛ فایل={licfile or 'پیدا نشد'}.",
        "" if licok else "مجوز استاندارد را در ریشه قرار دهید و متن آن را با مجوز ثبت‌شده در GitHub هماهنگ کنید.")
    sources=[p for p in paths if p.lower().endswith(SOURCE_SUFFIXES)]
    add("SOURCE","pass" if sources else "blocking","سورس شناسایی شد" if sources else "سورس پیدا نشد",
        f"{len(sources)} فایل با پسوندهای متداول سورس." ," " if sources else "سورس واقعی را در مخزن قرار دهید؛ APK جایگزین سورس نیست.")
    android=[p for p in paths if p.endswith(("AndroidManifest.xml","build.gradle","build.gradle.kts","gradlew"))]
    add("ANDROID_PROJECT","pass" if android else "review","ساختار اندروید" if android else "ساختار اندروید قطعی نیست",
        ", ".join(android[:8]) if android else "نشانه‌های رایج Android پیدا نشد.",
        "" if android else "اگر برنامه اندرویدی است فایل‌های Gradle و Manifest را مشخص کنید.")
    gradle=""
    for path in paths:
        if path.endswith(("build.gradle","build.gradle.kts")):
            try:
                blob=client.get(prefix+"/contents/"+urllib.parse.quote(path,safe="/")+"?ref="+urllib.parse.quote(branch))
                gradle+="\n"+base64.b64decode(blob.get("content","")).decode("utf-8","replace")
            except Exception: pass
    package_ids=sorted(set(PACKAGE_RE.findall(gradle)))
    add("PACKAGE_ID","pass" if package_ids else "review","شناسه پکیج استخراج شد" if package_ids else "شناسه پکیج استخراج نشد",
        ", ".join(package_ids) if package_ids else "applicationId یا namespace از Gradle قابل استخراج نبود.",
        "" if package_ids else "applicationId را در Gradle تعریف کنید یا در مستندات مشخص کنید.")
    def read_dependency_file(path):
        blob=client.get(prefix+"/contents/"+urllib.parse.quote(path,safe="/")+"?ref="+urllib.parse.quote(branch))
        raw=base64.b64decode(blob.get("content",""))
        return raw.decode("utf-8","replace")
    dependency_audit=audit_dependencies(paths,read_dependency_file,project_license=spdx)
    dep_status=dependency_audit["status"]
    dep_finding_status="pass" if dep_status=="compatible" else ("blocking" if dep_status=="incompatible" else "review")
    add("DEPENDENCY_LICENSES",dep_finding_status,
        "مجوز وابستگی‌ها سازگار است" if dep_status=="compatible" else ("وابستگی ناسازگار با GPL-3.0" if dep_status=="incompatible" else "ممیزی مجوز وابستگی‌ها نیازمند تکمیل است"),
        f"{dependency_audit['dependency_count']} وابستگی؛ {dependency_audit['unknown_license_count']} مجوز نامشخص؛ {dependency_audit['incompatible_count']} مورد ناسازگار. وضعیت: {dep_status}.",
        "" if dep_status=="compatible" else "قفل وابستگی‌ها را اضافه/به‌روز کنید و برای تمام وابستگی‌ها مجوز دقیق و سازگار با GPL-3.0 ارائه دهید؛ موارد نامشخص نیازمند بررسی انسانی هستند.")
    releases=client.get(prefix+"/releases?per_page=10"); releases=releases if isinstance(releases,list) else []
    apk_count=sum(1 for rel in releases for asset in rel.get("assets",[]) if str(asset.get("name","")).lower().endswith(".apk"))
    add("APK_RELEASE","pass" if apk_count else "blocking","APK در Release پیدا شد" if apk_count else "APK قابل دریافت پیدا نشد",
        f"{apk_count} فایل APK در ۱۰ انتشار اخیر." if apk_count else "در ۱۰ انتشار اخیر APK مشاهده نشد.",
        "" if apk_count else "یک GitHub Release بسازید و APK را به آن پیوست کنید.")
    blockers=sum(f.status=="blocking" for f in findings); reviews=sum(f.status=="review" for f in findings)
    decision="needs_correction" if blockers else ("manual_evidence_review" if reviews else "eligible_for_catalog_review")
    return {"schema_version":1,"repository":f"{owner}/{repo}","repository_url":f"https://github.com/{owner}/{repo}",
      "default_branch":branch,"name":meta.get("name"),"description":meta.get("description"),"license_spdx":spdx,"package_ids":package_ids,
      "release_apk_count":apk_count,"dependency_audit":dependency_audit,"decision":decision,"automatic_publication":False,
      "findings":[asdict(f) for f in findings],
      "limitations":["این بررسی ایستا است؛ سورس ناشر clone، build یا اجرا نمی‌شود.",
      "بررسی مجوز وابستگی‌ها بر اساس lockfile و داده‌های registry انجام می‌شود؛ فایل‌های بدون lock و مجوزهای نامشخص نیازمند بررسی انسانی هستند.",
      "تأیید امضای ناشر به مدرک مستقل نیاز دارد.","نتیجه موفق فقط پرونده را برای بررسی نهایی کاتالوگ آماده می‌کند."]}
def render_markdown(report):
    labels={"pass":"✅ موفق","blocking":"❌ نیازمند اصلاح","review":"⚠️ نیازمند بررسی"}
    lines=["## گزارش خودکار ارزیابی ناشر Idol Store",f"**مخزن:** [{report['repository']}]({report.get('repository_url','#')})",
      f"**نتیجه:** `{report['decision']}`","","| بررسی | وضعیت | جزئیات | اقدام لازم |","|---|---|---|---|"]
    for f in report["findings"]:
        lines.append("| "+" | ".join([f["title"].replace("|","\\|"),labels.get(f["status"],f["status"]),
          f["detail"].replace("|","\\|"),(f["remediation"] or "—").replace("|","\\|")])+" |")
    dep=report.get("dependency_audit") or {}
    lines += ["","### ممیزی مجوز وابستگی‌ها",f"- وضعیت: {dep.get('status','نامشخص')}",f"- تعداد وابستگی‌ها: {dep.get('dependency_count',0)}",f"- مجوزهای نامشخص/نیازمند بررسی: {dep.get('unknown_license_count',0)}",f"- ناسازگار با GPL-3.0: {dep.get('incompatible_count',0)}",*[f"- {x}" for x in dep.get("limitations",[])],"","### محدودیت‌های بررسی",*[f"- {x}" for x in report["limitations"]],
      "","این بررسی با ویرایش مجدد درخواست قابل تکرار است؛ گزارش به‌تنهایی مجوز انتشار یا اعتماد به امضای APK نیست."]
    return "\n".join(lines)
def main():
    body=os.getenv("PUBLISHER_ISSUE_BODY","")
    match=re.search(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?",body)
    try:
        if not match: raise ValueError("فیلد Repository URL خالی یا نامعتبر است.")
        report=audit_repository(match.group(0))
    except (ValueError,RuntimeError) as exc:
        report={"repository":"نامشخص","decision":"technical_error","findings":[{"title":"بررسی انجام نشد","status":"blocking","detail":str(exc),"remediation":"لینک را اصلاح کنید و دوباره درخواست دهید."}],
          "limitations":["هیچ کدی از مخزن ناشر اجرا نشده است."]}
    with open("publisher-review-report.md","w",encoding="utf-8") as f: f.write(render_markdown(report)+"\n")
    with open("publisher-review-report.json","w",encoding="utf-8") as f: json.dump(report,f,ensure_ascii=False,indent=2)
    print(json.dumps(report,ensure_ascii=False)); return 0
if __name__=="__main__": sys.exit(main())
