#!/usr/bin/env python3
"""Read-only real-image coverage measurement; record independent outcomes, not inferred accuracy."""
import argparse
import concurrent.futures
import json
import pathlib
import re
import subprocess
import time

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--binwake",required=True,type=pathlib.Path)
    ap.add_argument("--refs",required=True,type=pathlib.Path,help="one registry image reference per line; tags allowed for discovery, resolved digests are recorded")
    ap.add_argument("--output",required=True,type=pathlib.Path)
    ap.add_argument("--limit",type=int,default=500)
    ap.add_argument("--jobs",type=int,default=2)
    ap.add_argument("--platform",default="linux/amd64")
    ap.add_argument("--timeout",type=int,default=60)
    a=ap.parse_args()
    if not 1<=a.jobs<=4 or not 1<=a.limit<=1000 or not 10<=a.timeout<=300:
        ap.error("invalid corpus bounds")
    refs=list(dict.fromkeys(s.strip() for s in a.refs.read_text().splitlines() if s.strip() and not s.strip().startswith("#")))[:a.limit]
    if not refs:ap.error("empty input corpus")
    binary=str(a.binwake.resolve())
    def scan(ref):
        begin=time.monotonic()
        try:
            proc=subprocess.run([binary,"check","--abi","--platform",a.platform,"--require-platforms",a.platform,"--timeout",f"{a.timeout}s","--format","json","--",ref],capture_output=True,timeout=a.timeout+10)
            report=json.loads(proc.stdout)
            root=report.get("root_digest")
            pinned=ref.split("@")[0] if "@" in ref else re.sub(r":[^/:]+$","",ref)
            if root:pinned+="@"+root
            else:pinned=None
            return {"input":ref,"pinned":pinned,"status":report["status"],"exit":proc.returncode,
                    "platform":a.platform,"tool_version":report.get("tool_version"),
                    "codes":[f["code"] for r in report["results"] if r["status"]!="SKIPPED" for f in r["findings"]],
                    "elapsed_seconds":round(time.monotonic()-begin,3)}
        except (subprocess.TimeoutExpired,ValueError,KeyError,OSError):
            return {"input":ref,"pinned":None,"status":"INCONCLUSIVE","exit":2,"platform":a.platform,"codes":["CORPUS_SCAN_UNAVAILABLE"],"elapsed_seconds":round(time.monotonic()-begin,3)}
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as executor:
        rows=[]
        for row in executor.map(scan,refs):
            rows.append(row);print(json.dumps(row),flush=True)
    counts={s:sum(r["status"]==s for r in rows) for s in ("PASS","FAIL","INCONCLUSIVE")}
    resolved={r["pinned"] for r in rows if r["pinned"]}
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps({"method":"read-only static inspection; no independent runtime oracle for public images; tags resolved during scan","platform":a.platform,"attempted":len(rows),"distinct_resolved_references":len(resolved),"outcomes":counts,"cases":rows},indent=2)+"\n")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
