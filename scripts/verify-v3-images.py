#!/usr/bin/env python3
"""Opt-in static ABI scans of previously pinned public image controls."""
import argparse
import json
import pathlib
import runpy
import subprocess
import time

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary",type=pathlib.Path)
    p.add_argument("output",type=pathlib.Path)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    base=pathlib.Path(__file__).resolve().parent
    cases=runpy.run_path(str(base/"verify-v2-images.py"))["CASES"]
    cases=list(cases)+[("alpine-both","all","docker.io/library/alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2",0,"STARTUP_DEPENDENCIES_MATCH")]
    summary=[]
    for name,platform,image,v2_expected,_ in cases:
        flags=["check","--abi","--shell-delegation","--platform",platform,"--require-platforms","linux/amd64,linux/arm64" if platform=="all" else platform,"--format","json","--timeout","90s",image]
        start=time.monotonic()
        proc=subprocess.run([str(a.binary.resolve()),*flags],capture_output=True,timeout=110)
        report=json.loads(proc.stdout)
        (a.output/(name+".json")).write_bytes(proc.stdout)
        row={"case":name,"image":image,"platform":platform,"v2_expected_exit":v2_expected,
             "v3_exit":proc.returncode,"v3_status":report["status"],
             "findings":[f for r in report["results"] if r["status"]!="SKIPPED" for f in r["findings"]],
             "elapsed_seconds":round(time.monotonic()-start,3)}
        summary.append(row);print(json.dumps(row),flush=True)
    (a.output/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    # Wrong-architecture controls must not pass. Additional ABI unknowns are
    # explicitly recorded, not relabeled as compatible.
    return int(any(x["v3_exit"]!=1 for x in summary if x["v2_expected_exit"]==1))
if __name__=="__main__":
    raise SystemExit(main())
