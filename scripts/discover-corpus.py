#!/usr/bin/env python3
"""Resolve a bounded public Docker Hub tag census to distinct immutable digest targets."""
import argparse
import concurrent.futures
import json
import pathlib
import re
import urllib.parse
import urllib.request

DIGEST=re.compile(r"sha256:[0-9a-f]{64}$")
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--seed",required=True,type=pathlib.Path)
    ap.add_argument("--output",required=True,type=pathlib.Path)
    ap.add_argument("--index",required=True,type=pathlib.Path)
    ap.add_argument("--per-repo",type=int,default=24)
    ap.add_argument("--limit",type=int,default=550)
    a=ap.parse_args()
    if not 1<=a.per_repo<=50 or not 1<=a.limit<=1000:ap.error("invalid discovery bounds")
    repos=[]
    for line in a.seed.read_text().splitlines():
        line=line.strip()
        if not line or line.startswith("#"):continue
        repo=line.rsplit(":",1)[0].removeprefix("docker.io/")
        if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*",repo):ap.error("expected a public Docker Hub namespace/repository")
        if repo not in repos:repos.append(repo)
    if len(repos)>64:ap.error("repository count exceeds discovery budget")
    def discover(repo):
        entries=[];seen=set()
        try:
            for page in range(1,4):
                q=urllib.parse.urlencode({"page_size":100,"page":page,"ordering":"last_updated"})
                req=urllib.request.Request("https://hub.docker.com/v2/repositories/"+repo+"/tags?"+q,headers={"User-Agent":"binwake-corpus/1"})
                with urllib.request.urlopen(req,timeout=20) as res:
                    raw=res.read(8<<20)
                d=json.loads(raw)
                for tag in d["results"]:
                    digest=tag.get("digest")
                    if not isinstance(digest,str) or not DIGEST.fullmatch(digest) or digest in seen:continue
                    platforms=sorted({x.get("os","")+"/"+x.get("architecture","") for x in tag.get("images",[]) if x.get("os")=="linux" and x.get("architecture") in ("amd64","arm64")})
                    if not platforms:continue
                    seen.add(digest)
                    entries.append({"ref":"docker.io/"+repo+"@"+digest,"tag":tag["name"],"platforms":platforms,"repository":repo})
                    if len(entries)>=a.per_repo:return entries,None
                if not d.get("next"):break
        except (OSError,ValueError,KeyError) as ex:
            return entries,{"repository":repo,"error":type(ex).__name__}
        return entries,None
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        groups=list(pool.map(discover,repos))
    # Round-robin repositories for diversity; globally deduplicate manifest digests.
    rows=[];seen=set()
    for i in range(a.per_repo):
        for entries,_ in groups:
            if i>=len(entries):continue
            row=entries[i];digest=row["ref"].split("@")[1]
            if digest in seen:continue
            seen.add(digest);rows.append(row)
            if len(rows)>=a.limit:break
        if len(rows)>=a.limit:break
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text("\n".join(row["ref"] for row in rows)+"\n")
    index={"method":"Docker Hub public tag metadata, distinct digest references; metadata discovery is not an image scan or compatibility result","count":len(rows),"repositories":len({r["repository"] for r in rows}),"errors":[e for _,e in groups if e],"targets":rows}
    a.index.write_text(json.dumps(index,indent=2)+"\n")
    print(json.dumps({k:v for k,v in index.items() if k!="targets"}))
    return 0 if rows else 2
if __name__=="__main__":raise SystemExit(main())
