#!/usr/bin/env python3
"""Trusted public official CUDA image CPU startup controls. No GPU assumed."""
import json, pathlib, subprocess, sys, time, re, platform
binary, tag, output = sys.argv[1:]
out=pathlib.Path(output)
out.mkdir(parents=True,exist_ok=True)
def run(*args, **kwargs):
    return subprocess.run(args, text=True, capture_output=True, timeout=600, **kwargs)
pull=run("docker","pull","--platform","linux/amd64",tag)
if pull.returncode:
    (out/"acquisition.txt").write_text(pull.stdout+pull.stderr)
    raise SystemExit("official image acquisition failed: "+pull.stderr)
image=run("docker","image","inspect","--format","{{index .RepoDigests 0}}",tag)
assert image.returncode==0 and "@sha256:" in image.stdout,image.stderr
ref=image.stdout.strip()
kernel_match=re.match(r"^[0-9]+\.[0-9]+\.[0-9]+",platform.release())
assert kernel_match, "cannot establish native Docker host kernel"
kernel=kernel_match.group(0)
rows=[]
for name, executable, args in (("true","/bin/true",[]),("bash-version","/bin/bash",["--version"])):
    st=time.monotonic()
    native=run("docker","run","--rm","--network","none","--cap-drop","ALL","--security-opt","no-new-privileges","--entrypoint",executable,ref,*args)
    runtime_s=time.monotonic()-st
    # Infrastructure failures are not labeled as defect or ground truth.
    expected="PASS" if native.returncode==0 else "INCONCLUSIVE"
    st=time.monotonic()
    scan=run(binary,"check","--format","json","--abi","--platform","linux/amd64","--require-platforms","linux/amd64","--command",executable,"--target-kernel",kernel,"--timeout","8m",ref)
    scanner_s=time.monotonic()-st
    try:
        report=json.loads(scan.stdout)
        status=report["status"]
    except (ValueError, KeyError):
        status="INCONCLUSIVE"; report={"stderr":scan.stderr,"stdout":scan.stdout}
    row={"case":name,"image":ref,"platform":"linux/amd64","expected":expected,"native_exit":native.returncode,
         "native_stdout":native.stdout[:1000],"native_stderr":native.stderr[:1000],"scanner_exit":scan.returncode,
         "scanner_status":status,"native_seconds":runtime_s,"scanner_seconds":scanner_s,"scanner_report":report,"physical_gpu":False,"oracle_host_kernel":kernel}
    rows.append(row)
    print(json.dumps({k:v for k,v in row.items() if k!="scanner_report"}),flush=True)
    print("Scanner findings:",json.dumps([f for result in report.get("results",[]) for f in result.get("findings",[])]),flush=True)
(out/"evidence.json").write_text(json.dumps({"tag":tag,"digest":ref,"cases":rows},indent=2)+"\n")
if any(r["expected"]!="PASS" or r["scanner_exit"]!=0 or r["scanner_status"]!="PASS" for r in rows):
    raise SystemExit("one or more scoped CPU startup controls did not establish a match")
