#!/usr/bin/env python3
"""Read-only real-image coverage measurement; record independent outcomes, not inferred accuracy."""
import argparse
import concurrent.futures
import json
import hashlib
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
    ap.add_argument("--shard",type=int,default=0)
    ap.add_argument("--shards",type=int,default=1)
    ap.add_argument("--checkpoint",type=pathlib.Path)
    ap.add_argument("--cache-dir",type=pathlib.Path)
    ap.add_argument("--target-kernel",default="")
    a=ap.parse_args()
    if not 1<=a.jobs<=4 or not 1<=a.limit<=1000 or not 10<=a.timeout<=300 or not 1<=a.shards<=32 or not 0<=a.shard<a.shards:
        ap.error("invalid corpus bounds")
    refs=list(dict.fromkeys(s.strip() for s in a.refs.read_text().splitlines() if s.strip() and not s.strip().startswith("#")))[:a.limit]
    refs=refs[a.shard::a.shards]
    if not refs:ap.error("empty input corpus")
    binary=str(a.binwake.resolve())
    source_hash=hashlib.sha256(a.binwake.read_bytes()).hexdigest()
    identity={"binary_sha256":source_hash,"platform":a.platform,"target_kernel":a.target_kernel,"timeout":a.timeout,"shard":a.shard,"shards":a.shards,"refs_sha256":hashlib.sha256("\n".join(refs).encode()).hexdigest()}
    rows={}
    if a.checkpoint and a.checkpoint.exists():
        for line in a.checkpoint.read_text().splitlines():
            row=json.loads(line)
            if row.pop("identity")!=identity or row["input"] not in refs or row["input"] in rows:ap.error("checkpoint provenance mismatch")
            rows[row["input"]]=row
    flags=[]
    if a.cache_dir:flags+=["--cache-dir",str(a.cache_dir),"--cache-bytes",str(3<<30)]
    if a.target_kernel:flags+=["--target-kernel",a.target_kernel]
    def scan(ref):
        begin=time.monotonic()
        try:
            proc=subprocess.run([binary,"check","--abi","--platform",a.platform,"--require-platforms",a.platform,"--timeout",f"{a.timeout}s","--format","json",*flags,"--",ref],capture_output=True,timeout=a.timeout+10)
            report=json.loads(proc.stdout)
            root=report.get("root_digest")
            pinned=ref.split("@")[0] if "@" in ref else re.sub(r":[^/:]+$","",ref)
            if root:pinned+="@"+root
            else:pinned=None
            targets=[r for r in report["results"] if r.get("platform")==a.platform and r["status"]!="SKIPPED"]
            return {"input":ref,"pinned":pinned,"status":report["status"],"exit":proc.returncode,
                    "target_manifest_observed":any(r.get("digest") for r in targets),
                    "compressed_bytes":sum(r.get("compressed_bytes",0) for r in targets),
                    "uncompressed_bytes":sum(r.get("uncompressed_bytes",0) for r in targets),
                    "platform":a.platform,"tool_version":report.get("tool_version"),
                    "codes":[f["code"] for r in report["results"] if r["status"]!="SKIPPED" for f in r["findings"]],
                    "elapsed_seconds":round(time.monotonic()-begin,3)}
        except (subprocess.TimeoutExpired,ValueError,KeyError,OSError):
            return {"input":ref,"pinned":None,"status":"INCONCLUSIVE","exit":2,"platform":a.platform,"codes":["CORPUS_SCAN_UNAVAILABLE"],"elapsed_seconds":round(time.monotonic()-begin,3)}
    if a.checkpoint:a.checkpoint.parent.mkdir(parents=True,exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as executor:
        futures=[executor.submit(scan,ref) for ref in refs if ref not in rows]
        for future in concurrent.futures.as_completed(futures):
            row=future.result()
            rows[row["input"]]=row
            if a.checkpoint:
                with a.checkpoint.open("a") as stream:stream.write(json.dumps(dict(row,identity=identity))+"\n")
            print(json.dumps(row),flush=True)
    rows=[rows[ref] for ref in refs]
    counts={s:sum(r["status"]==s for r in rows) for s in ("PASS","FAIL","INCONCLUSIVE")}
    resolved={r["pinned"] for r in rows if r["pinned"]}
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps({"identity":identity,"method":"read-only static inspection; no independent runtime oracle for public images; tags resolved during scan","platform":a.platform,"attempted":len(rows),"distinct_resolved_references":len(resolved),"target_manifests_observed":sum(bool(r.get("target_manifest_observed")) for r in rows),"images_with_layer_bytes":sum(r.get("uncompressed_bytes",0)>0 for r in rows),"outcomes":counts,"cases":rows},indent=2)+"\n")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
