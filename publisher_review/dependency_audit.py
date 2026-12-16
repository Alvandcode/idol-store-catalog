"""Bounded dependency inventory and GPL-3.0 compatibility review.

Only lock/manifests are parsed as data. Publisher build scripts and code are never
imported, executed, cloned, or built by this module.
"""
from __future__ import annotations
import json, re, tomllib, urllib.error, urllib.parse, urllib.request, xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from typing import Callable

MAX_FILES = 80
MAX_PACKAGES = 500
MAX_LICENSE_LOOKUPS = 120
MAX_FILE_BYTES = 2_000_000
PERMISSIVE = {"MIT","ISC","0BSD","BSD-2-Clause","BSD-3-Clause","BSD-3-Clause-Clear","Apache-2.0","Zlib","BSL-1.0","CC0-1.0","Unlicense"}
COMPATIBLE = {
    "MIT","ISC","0BSD","BSD-2-Clause","BSD-3-Clause","BSD-3-Clause-Clear",
    "Apache-2.0","Zlib","BSL-1.0","CC0-1.0","Unlicense","MPL-2.0",
    "LGPL-2.1-or-later","LGPL-3.0-only","LGPL-3.0-or-later",
    "GPL-2.0-or-later","GPL-3.0-only","GPL-3.0-or-later","AGPL-3.0-only","AGPL-3.0-or-later",
}
INCOMPATIBLE = {"GPL-1.0-only","GPL-2.0-only","SSPL-1.0","BUSL-1.1"}
LOCK_NAMES = {
    "package-lock.json","npm-shrinkwrap.json","yarn.lock","pnpm-lock.yaml",
    "cargo.lock","poetry.lock","pipfile.lock","pubspec.lock","go.sum",
    "gemfile.lock","gradle.lockfile",
}
@dataclass
class Dependency:
    ecosystem: str
    name: str
    version: str
    license: str | None = None
    license_status: str = "unknown"
    source_file: str = ""

def normalize_license(value):
    if not isinstance(value,str): return None
    text=value.strip()
    aliases={"MIT License":"MIT","Apache License, Version 2.0":"Apache-2.0","Apache License 2.0":"Apache-2.0","ISC License":"ISC","The Unlicense":"Unlicense","Mozilla Public License 2.0":"MPL-2.0","GPL-3.0":"GPL-3.0-only","GPL-2.0":"GPL-2.0-only","Apache 2.0":"Apache-2.0"}
    return aliases.get(text,text)

def classify_license(value, project_license="GPL-3.0"):
    if not isinstance(value,str) or not value.strip(): return "unknown"
    expr=normalize_license(value) or ""
    target=normalize_license(project_license)
    if target not in ("GPL-3.0","GPL-3.0-only","GPL-3.0-or-later"):
        if target in PERMISSIVE:
            parts=re.split(r"\s+(AND|OR)\s+",expr)
            states=[]
            for token in parts[::2]:
                item=token.strip(" ()")
                states.append("compatible" if item in PERMISSIVE else ("incompatible" if item in INCOMPATIBLE else "review"))
            if "OR" in parts[1::2] and "compatible" in states: return "compatible"
            if "incompatible" in states: return "incompatible"
            return "compatible" if states and all(x=="compatible" for x in states) else "review"
        return "review"
    if re.search(r"\bWITH\b|LicenseRef-|\+",expr,re.I): return "review"
    if "(" in expr or ")" in expr: return "review"
    parts=re.split(r"\\s+(AND|OR)\\s+",expr)
    if len(parts)==1:
        token=parts[0].strip()
        return "compatible" if token in COMPATIBLE else ("incompatible" if token in INCOMPATIBLE else "review")
    operators=parts[1::2]
    if len(set(operators)) != 1: return "review"
    states=[]
    for token in parts[::2]:
        item=token.strip()
        states.append("compatible" if item in COMPATIBLE else ("incompatible" if item in INCOMPATIBLE else "review"))
    if operators[0]=="OR":
        if "compatible" in states: return "compatible"
        if all(x=="incompatible" for x in states): return "incompatible"
        return "review"
    if "incompatible" in states: return "incompatible"
    if all(x=="compatible" for x in states): return "compatible"
    return "review"

def _parse_lock(path, text):
    name=path.rsplit("/",1)[-1].lower()
    out=[]
    def add(ecosystem,pkg,version):
        pkg=str(pkg or "").strip(); version=str(version or "").strip()
        if pkg and version and len(pkg)<300 and len(version)<200:
            out.append((ecosystem,pkg,version))
    if name in ("package-lock.json","npm-shrinkwrap.json"):
        data=json.loads(text)
        for key,item in (data.get("packages") or {}).items():
            if not key or not key.startswith("node_modules/") or not isinstance(item,dict): continue
            pkg=key.split("node_modules/")[-1]
            add("npm",pkg,item.get("version"))
    elif name=="cargo.lock":
        for item in tomllib.loads(text).get("package",[]):
            if item.get("source","").startswith("registry+"): add("cargo",item.get("name"),item.get("version"))
    elif name=="poetry.lock":
        for item in tomllib.loads(text).get("package",[]): add("pypi",item.get("name"),item.get("version"))
    elif name=="pipfile.lock":
        data=json.loads(text)
        for section in ("default","develop"):
            for pkg,item in (data.get(section) or {}).items():
                if isinstance(item,dict): add("pypi",pkg,str(item.get("version","")).lstrip("="))
    elif name.startswith("requirements") and name.endswith((".lock",".txt")):
        for line in text.splitlines():
            line=line.split("#",1)[0].strip()
            m=re.match(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+!-]+)(?:\s*;.*)?$",line)
            if m: add("pypi",m.group(1),m.group(2))
    elif name=="gradle.lockfile":
        for line in text.splitlines():
            m=re.match(r"^([^:#\s]+):([^:#\s]+):([^=\s]+)(?:=.*)?$",line.strip())
            if m: add("maven",m.group(1)+":"+m.group(2),m.group(3))
    elif name=="go.sum":
        for line in text.splitlines():
            cols=line.split()
            if len(cols)>=2 and not cols[1].endswith("/go.mod"):
                version=cols[1].split("/")[0].lstrip("v")
                add("go",cols[0],version)
    elif name=="pubspec.lock":
        current=None
        for line in text.splitlines():
            m=re.match(r"^  ([A-Za-z0-9_-]+):\s*$",line)
            if m: current=m.group(1)
            v=re.match(r"    version:\s*['\"]?([^'\"]+)['\"]?\s*$",line)
            if current and v: add("pub",current,v.group(1)); current=None
    elif name=="gemfile.lock":
        section=False
        for line in text.splitlines():
            if line.strip()=="specs:": section=True; continue
            if section:
                m=re.match(r"^    ([A-Za-z0-9_.-]+) \(([^)]+)\)",line)
                if m: add("rubygems",m.group(1),m.group(2))
    elif name=="yarn.lock":
        current=[]
        for line in text.splitlines():
            if line and not line[0].isspace() and line.rstrip().endswith(":"):
                current=re.findall(r"(?:^|,\s*)\"?((?:@[^/\s]+/)?[^@\s]+)@[^,]+",line.rstrip(":"))
            m=re.match(r"\s+version\s+\"([^\"]+)\"",line)
            if m:
                for pkg in current: add("npm",pkg,m.group(1))
                current=[]
    elif name=="pnpm-lock.yaml":
        for line in text.splitlines():
            m=re.match(r"\s{2,}(/?((?:@[^/]+/)?[^@/:]+)@([^:()]+)):",line)
            if m: add("npm",m.group(2),m.group(3).lstrip("/"))
    return out

def _fetch_json(url):
    req=urllib.request.Request(url,headers={"User-Agent":"IdolStore-License-Audit/1.0","Accept":"application/json"})
    with urllib.request.urlopen(req,timeout=12) as response:
        raw=response.read(1_000_000)
    return json.loads(raw.decode("utf-8"))

def registry_license(ecosystem,name,version):
    try:
        if ecosystem=="npm":
            data=_fetch_json("https://registry.npmjs.org/"+urllib.parse.quote(name,safe="@/")+"/"+urllib.parse.quote(version,safe=""))
            lic=data.get("license")
            return lic if isinstance(lic,str) else (lic.get("type") if isinstance(lic,dict) else None)
        if ecosystem=="pypi":
            data=_fetch_json("https://pypi.org/pypi/"+urllib.parse.quote(name)+"/"+urllib.parse.quote(version)+"/json")
            info=data.get("info") or {}
            return info.get("license") or next((x.get("text") for x in info.get("classifiers",[]) if x.startswith("License :: OSI Approved :: ")),None)
        if ecosystem=="cargo":
            data=_fetch_json("https://crates.io/api/v1/crates/"+urllib.parse.quote(name)+"/"+urllib.parse.quote(version))
            return ((data.get("version") or {}).get("license"))
        if ecosystem=="maven":
            group,artifact=name.split(":",1)
            url="https://repo.maven.apache.org/maven2/"+group.replace(".","/")+"/"+artifact+"/"+version+"/"+artifact+"-"+version+".pom"
            req=urllib.request.Request(url,headers={"User-Agent":"IdolStore-License-Audit/1.0"})
            with urllib.request.urlopen(req,timeout=12) as response: raw=response.read(1_000_000)
            root=ET.fromstring(raw)
            return next((node.text.strip() for node in root.findall(".//{*}license/{*}name") if node.text and node.text.strip()),None)
    except (OSError,ValueError,KeyError,TypeError,urllib.error.URLError,ET.ParseError):
        return None
    return None

def audit_dependencies(paths, read_file: Callable[[str],str], resolver=registry_license, project_license=None):
    lockfiles=[p for p in paths if p.rsplit("/",1)[-1].lower() in LOCK_NAMES or
               (p.rsplit("/",1)[-1].lower().startswith("requirements") and p.lower().endswith((".lock",".txt")))]
    original_lockfile_count=len(lockfiles)
    lockfiles=lockfiles[:MAX_FILES]
    partial_sources=[p for p in lockfiles if p.rsplit("/",1)[-1].lower().startswith("requirements") and p.lower().endswith(".txt")]
    if not lockfiles:
        return {"status":"manual_review","project_license":project_license,"lockfiles":[],"dependency_count":0,"dependencies":[],
                "unknown_license_count":0,"incompatible_count":0,
                "limitations":["No supported dependency lockfile was found; transitive dependency licenses cannot be established."]}
    inventory=[]; parse_errors=[]
    for path in lockfiles:
        try:
            text=read_file(path)
            if not isinstance(text,str) or len(text.encode("utf-8"))>MAX_FILE_BYTES:
                parse_errors.append(path+": file exceeds size limit"); continue
            inventory.extend((eco,pkg,ver,path) for eco,pkg,ver in _parse_lock(path,text))
        except Exception as exc:
            parse_errors.append(path+": "+type(exc).__name__)
    # Deduplicate exact package/version pairs but retain all source lockfile paths.
    unique={}
    for eco,pkg,ver,path in inventory:
        key=(eco,pkg.lower(),ver)
        unique.setdefault(key,{"ecosystem":eco,"name":pkg,"version":ver,"source_files":[]})
        unique[key]["source_files"].append(path)
    all_items=list(unique.values())
    items=all_items[:MAX_PACKAGES]
    lookup_items=items[:MAX_LICENSE_LOOKUPS]
    with ThreadPoolExecutor(max_workers=10) as pool:
        license_values=list(pool.map(lambda item: resolver(item["ecosystem"],item["name"],item["version"]),lookup_items))
    for index,item in enumerate(items):
        license_value=normalize_license(license_values[index]) if index < len(license_values) else None
        item["license"]=license_value
        item["license_status"]=classify_license(license_value,project_license or "")
    unknown=sum(x["license_status"] in ("unknown","review") for x in items)
    incompatible=sum(x["license_status"]=="incompatible" for x in items)
    if incompatible: status="incompatible"
    elif not project_license or not all_items or parse_errors or partial_sources or original_lockfile_count>MAX_FILES or len(inventory)>MAX_PACKAGES or len(all_items)>MAX_LICENSE_LOOKUPS: status="manual_review"
    elif unknown: status="manual_review"
    else: status="compatible"
    return {"status":status,"project_license":project_license,"lockfiles":lockfiles,"truncated_lockfile_count":max(0,original_lockfile_count-MAX_FILES),"dependency_count":len(all_items),"analyzed_dependency_count":len(items),"license_lookup_count":len(lookup_items),
            "dependencies":items,"unknown_license_count":unknown,"incompatible_count":incompatible,"partial_dependency_sources":partial_sources,
            "parse_errors":parse_errors,
            "limitations":["License metadata is retrieved from package registries and may be missing or publisher-supplied; retain the source license text for legal review.",
              "Only supported lockfile formats are inventoried. Dynamic, vendored, generated, Git URL and unsupported ecosystem dependencies require manual review.",
              "GPL-3.0 compatibility classification is conservative and is not legal advice."]}
