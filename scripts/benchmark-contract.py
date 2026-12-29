#!/usr/bin/env python3
"""Generate controlled OCI layouts; benchmark static scopes, never run image bytes.

The expected labels describe the explicitly selected Binwake compatibility
contract, not proof of runtime startup. Tare results measure its standalone
offline scan, not its configurable command/file tests.
"""
import argparse
import collections
import hashlib
import gzip
import tarfile
import io
import json
import os
import pathlib
import platform
import runpy
import signal
import statistics
import subprocess
import tempfile
import time
import zipfile

BASE = pathlib.Path(__file__).resolve().parent
M = runpy.run_path(str(BASE / "smoke-registry.py"))

def layout(root, arch, files, startup=True, user=None):
    M["objects"].clear()
    machine = {"amd64":62,"arm64":183,"riscv64":243,"ppc64le":21,"s390x":22}[arch]
    desc = M["image"](arch, machine, startup=startup, files=files)
    if user:
        manifest = json.loads(M["objects"][desc["digest"]][0])
        config = json.loads(M["objects"][manifest["config"]["digest"]][0])
        config["config"]["User"] = user
        manifest["config"] = M["descriptor"](M["dump"](config), M["C"])
        desc = M["descriptor"](M["dump"](manifest), M["M"])
        desc["platform"] = {"os": "linux", "architecture": arch}
    blobs = root / "blobs" / "sha256"
    blobs.mkdir(parents=True)
    for digest, (body, _) in M["objects"].items():
        (blobs / digest.split(":")[1]).write_bytes(body)
    (root / "index.json").write_bytes(M["dump"]({"schemaVersion": 2, "mediaType": M["I"], "manifests": [desc]}))
    (root / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')

def jar(payload):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("lib/native.so", payload)
    return stream.getvalue()

def cases(arch, repeat):
    m = 62 if arch == "amd64" else 183
    other = 183 if arch == "amd64" else 62
    elf = M["fixture_elf"]
    dynamic = M["dynamic_elf"]
    loader = "/lib64/ld-linux-x86-64.so.2" if arch == "amd64" else "/lib/ld-linux-aarch64.so.1"
    app = ("app", elf(m), 0o755)
    dep = [("app", dynamic(m, loader, "/lib/libfixture.so"), 0o755),
           (loader.lstrip("/"), elf(m), 0o755)]
    marker = ("fixture-id", f"{arch}:{repeat}".encode(), 0o644)
    fixtures = [
        ("native-match", [app], [], "PASS", True, None),
        ("wrong-architecture", [("app", elf(other), 0o755)], [], "FAIL", True, None),
        ("missing-startup", [("other", elf(m), 0o755)], [], "FAIL", True, None),
        ("no-execute-bit", [("app", elf(m), 0o644)], [], "FAIL", True, None),
        ("missing-loader", [("app", dynamic(m, loader), 0o755)], [], "FAIL", True, None),
        ("missing-library", dep, ["--dependencies"], "FAIL", True, None),
        ("library-match", dep + [("lib/libfixture.so", dynamic(m, shared=True), 0o644)], ["--dependencies"], "PASS", True, None),
        ("wrong-library-architecture", dep + [("lib/libfixture.so", dynamic(other, shared=True), 0o644)], ["--dependencies"], "FAIL", True, None),
        ("scope-match", [app, ("opt/native.node", elf(m), 0o644)], ["--scope", "/opt"], "PASS", True, None),
        ("scope-wrong-architecture", [app, ("opt/native.node", elf(other), 0o644)], ["--scope", "/opt"], "FAIL", True, None),
        ("jar-wrong-architecture", [app, ("opt/lib.jar", jar(elf(other)), 0o644)], ["--scope", "/opt","--strict-archive-architecture"], "FAIL", True, None),
        ("unsupported-archive", [app, ("opt/lib.jar", b"not zip", 0o644)], ["--scope", "/opt"], "INCONCLUSIVE", True, None),
        ("unknown-launch-user", [app], ["--permissions"], "INCONCLUSIVE", True, "named-user"),
        ("no-command", [app], [], "INCONCLUSIVE", False, None),
    ]
    for name, files, flags, expected, startup, user in fixtures:
        yield name, files + [marker], flags, expected, startup, user

def run(cmd):
    # wait4 provides per-process peak RSS on Linux; cap invocation duration.
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        start = time.perf_counter()
        p = subprocess.Popen(cmd, stdout=out, stderr=err, start_new_session=True)
        while True:
            pid, status, usage = os.wait4(p.pid, os.WNOHANG)
            if pid:
                break
            if time.perf_counter() - start > 15:
                os.killpg(p.pid, signal.SIGKILL)
                _, status, usage = os.wait4(p.pid, 0)
                break
            time.sleep(.001)
        p.returncode = os.waitstatus_to_exitcode(status)
        elapsed = (time.perf_counter() - start) * 1000
        out.seek(0)
        err.seek(0)
        try:
            data = json.load(out)
        except (ValueError, UnicodeError):
            data = None
        return p.returncode, data, round(elapsed, 3), usage.ru_maxrss, err.read(512).decode(errors="replace")

def measure(binary, root, arch, flags, tare=False):
    if tare:
        cmd = [binary, "scan", "-i", str(root), "--platform", "linux/" + arch, "--path", "/", "--json"]
    else:
        cmd = [binary, "check", "--platform", "linux/" + arch, "--format", "json", *flags, "--layout", str(root)]
    rc, data, ms, rss, err = run(cmd)
    if tare:
        # Errors without a structured report are operationally inconclusive.
        summary = (data or {}).get("summary", {})
        status = "FAIL" if rc == 1 and summary.get("errors", 0) > 0 else "PASS" if rc == 0 and data is not None else "INCONCLUSIVE"
        codes = []
    else:
        status = (data or {}).get("status", "INCONCLUSIVE")
        if {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 2}.get(status) != rc:
            status = "INCONCLUSIVE"
        codes = [f["code"] for r in (data or {}).get("results", []) for f in r.get("findings", [])]
    return {"status": status, "exit": rc, "ms": ms, "peak_rss_kib": rss, "codes": codes,
            **({"tare_summary": summary, "tare_truncated": bool((data or {}).get("truncated"))} if tare else {}),
            **({"diagnostic": err} if data is None else {})}


def measure_cst(binary, root, arch, require_library):
    index=json.loads((root/"index.json").read_bytes())
    blob=lambda digest:(root/"blobs"/"sha256"/digest.split(":")[1]).read_bytes()
    manifest=json.loads(blob(index["manifests"][0]["digest"]))
    config=blob(manifest["config"]["digest"])
    image=root/"image.tar"
    with tarfile.open(image,"w") as t:
        def add(name,body):
            h=tarfile.TarInfo(name);h.size=len(body);h.mode=0o644;t.addfile(h,io.BytesIO(body))
        add("config.json",config)
        layers=[]
        for i,layer in enumerate(manifest["layers"]):
            name=f"layer-{i}.tar";add(name,gzip.decompress(blob(layer["digest"])));layers.append(name)
        add("manifest.json",json.dumps([{"Config":"config.json","RepoTags":["fixture:latest"],"Layers":layers}]).encode())
    tests=[{"name":"configured launch executable","path":"/app","shouldExist":True,"isExecutableBy":"any"}]
    if require_library:
        tests.append({"name":"configured dependency path","path":"/lib/libfixture.so","shouldExist":True})
    config_file=root/"cst-config.yaml"
    config_file.write_text(json.dumps({"schemaVersion":"2.0.0","fileExistenceTests":tests}))
    rc,data,ms,rss,err=run([binary,"test","--driver","tar","--image",str(image),"--config",str(config_file),"--platform","linux/"+arch,"--output","json","--no-color"])
    status="INCONCLUSIVE"
    if data is not None and data.get("Total")==len(tests):
        if rc==0 and data.get("Pass")==len(tests): status="PASS"
        elif rc==1 and data.get("Fail",0)>0: status="FAIL"
    return {"status":status,"exit":rc,"ms":ms,"peak_rss_kib":rss,"configured_assertions":len(tests),"assertion_results":(data or {}).get("Results",[]),**({"diagnostic":err} if data is None else {})}

def summarize(rows, tool):
    applicable = [r for r in rows if tool in r]
    confusion = collections.Counter((r["expected"], r[tool]["status"]) for r in applicable)
    times = [r[tool]["ms"] for r in applicable]
    return {"cases": len(applicable), "matches_contract_labels": sum(n for (a,b),n in confusion.items() if a == b),
            "outcomes": {f"{a}->{b}": n for (a,b),n in sorted(confusion.items())},
            "median_ms": round(statistics.median(times), 3),
            "p95_ms": sorted(times)[max(0, (len(times)*95+99)//100-1)],
            "peak_rss_kib": max(r[tool]["peak_rss_kib"] for r in applicable)}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binwake", required=True)
    p.add_argument("--tare")
    p.add_argument("--tare-commit")
    p.add_argument("--cst")
    p.add_argument("--cst-commit")
    p.add_argument("--repeat", type=int, default=8)
    p.add_argument("--output", required=True)
    a = p.parse_args()
    if not 1 <= a.repeat <= 50:
        p.error("repeat must be 1-50")
    binary = str(pathlib.Path(a.binwake).resolve())
    tare = str(pathlib.Path(a.tare).resolve()) if a.tare else None
    cst=str(pathlib.Path(a.cst).resolve()) if a.cst else None
    rows = []
    for arch in ("amd64", "arm64"):
        for repeat in range(a.repeat):
            for name, files, flags, expected, startup, user in cases(arch, repeat):
                with tempfile.TemporaryDirectory(prefix="binwake-contract-") as temp:
                    root = pathlib.Path(temp)
                    layout(root, arch, files, startup, user)
                    row = {"case": name, "arch": arch, "variant": repeat, "expected": expected,
                           "layout_index_sha256": hashlib.sha256((root/"index.json").read_bytes()).hexdigest(),
                           "binwake": measure(binary, root, arch, flags)}
                    if tare:
                        row["tare_scan"] = measure(tare, root, arch, [], tare=True)
                    if cst:
                        row["cst_tar"]=measure_cst(cst,root,arch,name in ("missing-library","library-match","wrong-library-architecture"))
                    rows.append(row)
    summary = {"method": "generated structural ELF fixtures with unique layer markers; no payload execution; repeated fault families, not independent production images",
               "host": platform.machine(), "repeat": a.repeat,
               "binwake_version": subprocess.check_output([binary, "version"], text=True).strip(),
               "binwake": summarize(rows, "binwake")}
    if tare:
        summary.update(tare_commit=a.tare_commit, tare_version=subprocess.check_output([tare,"version"],text=True).strip(),
                       tare_scan=summarize(rows,"tare_scan"))
    if cst:
        summary.update(cst_commit=a.cst_commit,cst_tar=summarize(rows,"cst_tar"))
    pathlib.Path(a.output).write_text(json.dumps({"summary": summary, "cases": rows}, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    if any(r["expected"] != r["binwake"]["status"] for r in rows):
        raise SystemExit("Binwake contract fixture mismatch")

if __name__ == "__main__":
    main()
