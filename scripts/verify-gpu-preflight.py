#!/usr/bin/env python3
"""Test the GPU projection using compiler-generated mock DSOs, NOT real CUDA."""
import datetime as dt
import importlib.util
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

p = pathlib.Path(__file__).with_name("verify-distro-loader.py")
spec = importlib.util.spec_from_file_location("distro", p)
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)


def main():
    binary = str(pathlib.Path(sys.argv[1]).resolve())
    with tempfile.TemporaryDirectory(prefix="binwake-gpu-") as name:
        tmp = pathlib.Path(name)
        app, loader, good, bad = d.compiler_fixture(tmp, "libcuda.so.1", "/opt/binwake-gpu")
        files = [("app", app.read_bytes(), 0o755),
                 (str(loader).lstrip("/"), loader.read_bytes(), 0o755),
                 ("opt/binwake-gpu/.keep", b"", 0o644)]
        image = tmp / "image"
        root, child = d.layout(image, files)
        bundle = tmp / "bundle"
        bundle.mkdir()
        copied = bundle / "libcuda.so.1"
        contract = tmp / "contract.json"
        now = dt.datetime.now(dt.timezone.utc)
        baseline = {"schema_version": 1, "root_digest": root, "image_digest": child,
                    "platform": "linux/" + d.ARCH, "node_id": "fixture-node",
                    "observed_at": now.isoformat(), "driver_version": "550.54.14", "complete": True,
                    "mounts": [{"destination": "/opt/binwake-gpu/libcuda.so.1",
                                "file": copied.name, "sha256": "", "read_only": True}]}

        # Independent execution: LD_LIBRARY_PATH supplies the locally
        # compiled mock library, not a GPU device or a genuine NVIDIA driver.
        for lib, expected in ((good, 0), (bad, 1)):
            rc, error = d.oracle(app, {"PATH": "/usr/bin:/bin", "LD_BIND_NOW": "1",
                                      "LD_LIBRARY_PATH": str(lib.parent), "LC_ALL": "C"})
            assert (rc == 0) == (expected == 0), (lib, rc, error)
            print("Mock driver native oracle", lib.parent.name, "exit", rc)

        rows = []
        def check(label, data, expected, code, mutate=None, target_image=None):
            copied.write_bytes(data)
            c = json.loads(json.dumps(baseline))
            c["mounts"][0]["sha256"] = d.digest(data)
            if mutate:
                mutate(c)
            contract.write_text(json.dumps(c))
            r = subprocess.run([binary, "gpu-preflight", "--layout", str(target_image or image), "--contract", str(contract),
                                "--bundle", str(bundle), "--node-id", "fixture-node",
                                "--min-driver", "535.104.05"], capture_output=True, text=True, timeout=60)
            report = json.loads(r.stdout)
            codes = [f["code"] for f in report["findings"]]
            codes += [f["code"] for x in (report.get("projected") or {}).get("results", [])
                      for f in x.get("findings", [])]
            assert r.returncode == expected and code in codes and not report["cuda_executed"], report
            if label == "correct":
                assert report["image_only"]["status"] == "FAIL" and report["projected"]["status"] == "PASS", report
                assert report["projected"]["policy_hash"] != report["image_only"]["policy_hash"], report
                assert "gpu-projected-libraries" in report["projected"]["checks"], report
            rows.append({"case": label, "exit": r.returncode, "status": report["status"], "codes": codes,
                         "report": report})
            print(label, report["status"], codes)

        good_bytes = good.read_bytes()
        check("correct", good_bytes, 0, "GPU_PROJECTED_STARTUP_MATCH")
        check("missing-symbol", bad.read_bytes(), 1, "ABI_SYMBOL_MISSING")
        wrong = bytearray(good_bytes)
        wrong[18:20] = (183 if d.MACHINE == 62 else 62).to_bytes(2, "little")
        check("wrong-architecture", bytes(wrong), 1, "GPU_LIBRARY_ARCH_MISMATCH")
        check("old-driver", good_bytes, 1, "GPU_DRIVER_TOO_OLD",
              lambda c: c.update(driver_version="530.30.02"))
        check("tampered", good_bytes, 2, "GPU_CONTRACT_UNVERIFIED",
              lambda c: c["mounts"][0].update(sha256="sha256:" + "0"*64))
        check("incomplete", good_bytes, 2, "GPU_CONTRACT_UNVERIFIED",
              lambda c: c.update(complete=False))
        check("wrong-node", good_bytes, 2, "GPU_CONTRACT_UNVERIFIED",
              lambda c: c.update(node_id="different-node"))
        check("stale", good_bytes, 2, "GPU_CONTRACT_UNVERIFIED",
              lambda c: c.update(observed_at=(now-dt.timedelta(hours=2)).isoformat()))
        check("wrong-image", good_bytes, 2, "GPU_IMAGE_UNVERIFIED",
              lambda c: c.update(image_digest="sha256:" + "1"*64))
        check("unsafe-destination", good_bytes, 2, "GPU_CONTRACT_UNVERIFIED",
              lambda c: c["mounts"][0].update(destination="/opt/../libcuda.so.1"))
        check("unknown-mount-parent", good_bytes, 2, "GPU_MOUNT_UNVERIFIED",
              lambda c: c["mounts"][0].update(destination="/unverified/libcuda.so.1"))
        check("writable-mount", good_bytes, 2, "GPU_CONTRACT_UNVERIFIED",
              lambda c: c["mounts"][0].update(read_only=False))
        # Wrong SONAME: an arbitrary renamed object is not trusted as a CUDA provider.
        other = good_bytes.replace(b"libcuda.so.1", b"libfake.so.1")
        assert other != good_bytes
        check("wrong-soname", other, 2, "GPU_MOUNT_UNVERIFIED")
        # If libcuda is only available for a possible future dlopen(), a
        # static startup that does not traverse it cannot yield GPU PASS.
        static_src = tmp / "static.c"
        static_src.write_text((tmp / "main.c").read_text().replace("extern int fixture_value(void);", "static int fixture_value(void) { return 42; }"))
        static_app = tmp / "static-app"
        d.run("cc", "-nostdlib", "-static", "-no-pie", "-fno-stack-protector",
              "-o", str(static_app), str(static_src))
        static_image = tmp / "static-image"
        static_root, static_child = d.layout(static_image, [("app", static_app.read_bytes(), 0o755), files[-1]])
        check("not-traversed", good_bytes, 2, "GPU_DRIVER_NOT_TRAVERSED",
              lambda c: c.update(root_digest=static_root, image_digest=static_child), static_image)
        if len(sys.argv) > 2:
            pathlib.Path(sys.argv[2]).write_text(json.dumps({"mock_cuda_only": True, "cases": rows}, indent=2)+"\n")
        print("GPU projection controls passed; no GPU or CUDA runtime was exercised")


if __name__ == "__main__":
    main()
