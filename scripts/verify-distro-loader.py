#!/usr/bin/env python3
"""Compare Binwake to actual native loader execution; never run registry payloads."""
import argparse
import hashlib
import json
import os
import pathlib
import platform
import runpy
import shutil
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
M = runpy.run_path(str(ROOT / "scripts/smoke-registry.py"))
ARCH, MACHINE = {"x86_64": ("amd64", 62), "aarch64": ("arm64", 183)}[platform.machine()]


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def run(*args, **kw):
    return subprocess.run(args, check=True, **kw)


def layout(out, files):
    M["objects"].clear()
    desc = M["image"](ARCH, MACHINE, files=files)
    blobs = out / "blobs" / "sha256"
    blobs.mkdir(parents=True)
    for dg, (body, _) in M["objects"].items():
        (blobs / dg.split(":")[1]).write_bytes(body)
    index = json.dumps({"schemaVersion": 2, "mediaType": M["I"], "manifests": [desc]}).encode()
    (out / "index.json").write_bytes(index)
    (out / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    return digest(index), desc["digest"]


def compiler_fixture(tmp, soname, app_rpath):
    """Compiler-generated DSOs and libc-free entrypoint, native on both platforms."""
    source = tmp / "main.c"
    source.write_text("""extern int fixture_value(void);
void _start(void) {
    long result = fixture_value() == 42 ? 0 : 1;
#if defined(__x86_64__)
    __asm__ volatile("syscall" : : "a"(60L), "D"(result) : "rcx", "r11", "memory");
#elif defined(__aarch64__)
    register long x0 __asm__("x0") = result;
    register long x8 __asm__("x8") = 93;
    __asm__ volatile("svc 0" : : "r"(x0), "r"(x8) : "memory");
#endif
    __builtin_unreachable();
}
""")
    good = tmp / "good.c"
    good.write_text("int fixture_value(void) { return 42; }\n")
    bad = tmp / "bad.c"
    bad.write_text("int removed_symbol(void) { return 7; }\n")
    goodd, badd = tmp / "good", tmp / "bad"
    goodd.mkdir()
    badd.mkdir()
    basename = pathlib.PurePosixPath(soname).name
    for d, src in ((goodd, good), (badd, bad)):
        run("cc", "-shared", "-fPIC", "-nostdlib", "-fno-stack-protector",
            "-Wl,-soname," + soname, "-o", str(d / basename), str(src))
    # Derive the actual toolchain interpreter, not a guessed distro path.
    probe = tmp / "probe"
    run("cc", "-x", "c", "-o", str(probe), "-", input=b"int main(void){return 0;}\n")
    readelf = subprocess.check_output(["readelf", "-lW", str(probe)], text=True)
    loader = next(line.split("Requesting program interpreter: ", 1)[1].split("]")[0]
                  for line in readelf.splitlines() if "Requesting program interpreter:" in line)
    app = tmp / "app"
    run("cc", "-nostdlib", "-no-pie", "-fno-stack-protector",
        "-Wl,--dynamic-linker," + loader, "-Wl,-z,now", "-Wl,-rpath," + app_rpath,
        "-o", str(app), str(source), str(goodd / basename))
    return app, pathlib.Path(loader), goodd / basename, badd / basename


def scan(binary, app_layout):
    p = subprocess.run([binary, "check", "--abi", "--platform", "linux/" + ARCH,
                        "--require-platforms", "linux/" + ARCH, "--format", "json",
                        "--layout", str(app_layout)], capture_output=True, text=True, timeout=45)
    return p.returncode, json.loads(p.stdout)


def oracle(app, env=None):
    try:
        p = subprocess.run([str(app)], env=env, capture_output=True, text=True, timeout=5)
    except subprocess.TimeoutExpired as e:
        raise AssertionError("native loader fixture timed out") from e
    # Negative controls must actually reach the loader and report a failure,
    # not silently count a signal or test harness failure as a match.
    if p.returncode < 0:
        raise AssertionError(f"native process killed by signal {p.returncode}: {p.stderr}")
    return p.returncode, p.stderr.strip()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("binwake", nargs="?", help="versioned native Binwake binary")
    p.add_argument("--oracle-only", action="store_true", help="only run the native control; no scanner claim")
    p.add_argument("--output", type=pathlib.Path)
    a = p.parse_args()
    if not a.oracle_only and not a.binwake:
        p.error("provide a scanner or explicitly use --oracle-only")
    rows = []
    with tempfile.TemporaryDirectory(prefix="binwake-distro-") as name:
        tmp = pathlib.Path(name)
        os_release = pathlib.Path("/etc/os-release").read_text().strip()
        print("Native distro:", os_release.replace("\n", " | "))
        for search in ("absolute-needed", "origin-runpath"):
            work = tmp / search
            work.mkdir()
            target = work / "mounted" / "libbinwake_distro.so.1"
            target.parent.mkdir()
            # Test both explicit DT_NEEDED and a SONAME resolved through the
            # real loader's $ORIGIN RUNPATH expansion.
            soname, rpath = ((str(target), str(target.parent)) if search == "absolute-needed"
                             else (target.name, "$ORIGIN/mounted"))
            app, loader, good, bad = compiler_fixture(work, soname, rpath)
            installed = (str(target).lstrip("/") if search == "absolute-needed"
                         else "mounted/" + target.name)
            common = [("app", app.read_bytes(), 0o755),
                      (str(loader).lstrip("/"), loader.read_bytes(), 0o755)]
            print("Native loader:", loader, digest(loader.read_bytes()), "platform", ARCH, "search", search)
            for case, provider, expected in (("present", good, "PASS"),
                                              ("missing", None, "FAIL"),
                                              ("symbol-removed", bad, "FAIL")):
                target.unlink(missing_ok=True)
                files = list(common)
                if provider is not None:
                    shutil.copyfile(provider, target)
                    files.append((installed, provider.read_bytes(), 0o644))
                path = work / ("layout-" + case)
                root, image = layout(path, files)
                rc, diagnostic = oracle(app, {"PATH": "/usr/bin:/bin", "LD_BIND_NOW": "1", "LC_ALL": "C"})
                if expected == "PASS":
                    assert rc == 0, (case, rc, diagnostic)
                else:
                    assert rc != 0 and diagnostic, (case, rc, diagnostic)
                    assert ("libbinwake_distro" in diagnostic or "fixture_value" in diagnostic), diagnostic
                row = {"case": case, "search": search, "platform": "linux/" + ARCH, "loader": str(loader),
                       "loader_sha256": digest(loader.read_bytes()), "root_digest": root,
                       "image_digest": image, "native_exit": rc, "native_diagnostic": diagnostic,
                       "expected": expected}
                if not a.oracle_only:
                    sr, report = scan(str(pathlib.Path(a.binwake).resolve()), path)
                    row.update(scanner_exit=sr, scanner_status=report["status"], scanner_report=report)
                    assert (sr, report["status"]) == (0 if expected == "PASS" else 1, expected), row
                rows.append(row)
                print(json.dumps({k: v for k, v in row.items() if k != "scanner_report"}, sort_keys=True))
    result = {"os_release": os_release, "oracle_only": a.oracle_only, "cases": rows}
    if a.output:
        a.output.write_text(json.dumps(result, indent=2) + "\n")
    print("Native loader controls passed" if a.oracle_only else "Native loader/scanner differential controls passed")


if __name__ == "__main__":
    main()
