#!/usr/bin/env python3
"""Authorized, local Docker/CDI GPU oracle. Keeps static and runtime verdicts separate.

Run only on a disposable, trusted single-GPU staging host already configured
for NVIDIA CDI. No privileged containers or host configuration changes.
The probe is mounted read-only; static image scan does not cover that probe.
Private evidence is intentionally not uploaded or committed.
"""
import argparse
import hashlib
import json
import os
import pathlib
import platform
import re
import subprocess
import uuid


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def run(*args, timeout=120):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def parse_json(result):
    try:
        return json.loads(result.stdout)
    except (ValueError, TypeError):
        raise SystemExit("expected a structured result, got an infrastructure error")


def container(image, probe, device=None):
    name = "binwake-gpu-oracle-" + uuid.uuid4().hex
    common = ["docker", "run", "--name", name, "--rm", "--pull", "never",
              "--runtime", "runc", "--network", "none", "--cap-drop", "ALL",
              "--security-opt", "no-new-privileges",
              "--mount", f"type=bind,source={probe},target=/binwake-probe,readonly"]
    if device is None:
        common += ["--env", "NVIDIA_VISIBLE_DEVICES=void",
                   "--entrypoint", "/binwake-probe", image]
    else:
        # The same process that launched the kernel identifies its loaded
        # provider via dladdr. Hash that exact resolved library in-container.
        shell = """set -eu
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
set +e
/binwake-probe 2>"$tmp"
rc=$?
set -e
if [ "$rc" -ne 0 ]; then cat "$tmp" >&2; exit "$rc"; fi
provider=$(sed -n 's/^provider_path=//p' "$tmp")
case "$provider" in /*) ;; *) exit 2;; esac
hash=$(sha256sum -- "$provider")
printf 'provider_sha256=%s\\n' "${hash%% *}"
"""
        common += ["--device", device, "--entrypoint", "/bin/sh", image, "-c", shell]
    try:
        return run(*common, timeout=90)
    except subprocess.TimeoutExpired:
        # Remove only our uniquely named ephemeral container.
        run("docker", "rm", "-f", name, timeout=30)
        raise SystemExit("container timed out; attempted cleanup")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=pathlib.Path)
    parser.add_argument("--spec", required=True, type=pathlib.Path)
    parser.add_argument("--image", required=True)
    parser.add_argument("--probe", required=True, type=pathlib.Path)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    parser.add_argument("--min-driver", required=True, help="workload-declared policy")
    args = parser.parse_args()
    require(re.fullmatch(r"nvidia/cuda@sha256:[a-f0-9]{64}", args.image),
            "use an immutable official nvidia/cuda digest")
    require(platform.machine() in ("x86_64", "aarch64"), "native Linux host required")
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    native_platform = "linux/" + arch
    kernel = re.match(r"^\d+\.\d+\.\d+", platform.release())
    require(kernel is not None, "cannot establish host kernel")
    binary, probe, spec = (p.resolve(strict=True) for p in (args.binary, args.probe, args.spec))
    require("," not in str(probe), "probe path cannot contain commas")
    require(os.environ.get("DOCKER_HOST", "unix:///var/run/docker.sock") == "unix:///var/run/docker.sock",
            "DOCKER_HOST must not select a remote daemon")
    context = run("docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    require(context.returncode == 0 and context.stdout.strip() == "unix:///var/run/docker.sock",
            "requires local Docker daemon, not a remote context")
    info = run("docker", "info", "--format", "{{.OSType}}/{{.Architecture}}")
    require(info.returncode == 0 and info.stdout.strip() in
            (f"linux/{platform.machine()}", native_platform), "native Docker host required")
    toolkit = run("nvidia-ctk", "--version")
    device = "nvidia.com/gpu=0"
    cdi = run("nvidia-ctk", "cdi", "list")
    require(toolkit.returncode == 0 and cdi.returncode == 0 and
            device in cdi.stdout.split(), "NVIDIA Toolkit CDI device not enumerated")
    inventory = run("nvidia-smi", "--query-gpu=name,driver_version",
                    "--format=csv,noheader")
    lines = inventory.stdout.strip().splitlines()
    require(inventory.returncode == 0 and len(lines) == 1,
            "use a dedicated single-GPU staging host")
    gpu, driver = (s.strip() for s in lines[0].rsplit(",", 1))

    args.output.mkdir(mode=0o700)
    out = args.output.resolve()
    record = {"scope": "official image CPU startup, real CDI capture, separate CUDA kernel oracle",
              "image": args.image, "platform": native_platform, "observed_kernel": kernel.group(),
              "toolkit_version": toolkit.stdout.strip(), "gpu": gpu, "driver": driver,
              "spec_digest": sha(spec), "probe_sha256": sha(probe), "static_projection_executed_cuda": False}
    def write():
        (out / "runtime-evidence.json").write_text(json.dumps(record, indent=2) + "\n")
    write()
    pull = run("docker", "pull", "--platform", native_platform, args.image, timeout=600)
    require(pull.returncode == 0, "official image pull failed")
    scan = run(str(binary), "check", "--format", "json", "--abi", "--platform", native_platform,
               "--require-platforms", native_platform, "--command", "/bin/true",
               "--target-kernel", kernel.group(), "--timeout", "8m", args.image, timeout=540)
    report = parse_json(scan)
    record["image_only"] = {"exit": scan.returncode, "report": report}
    root = report.get("root_digest")
    candidates = [r for r in report.get("results", []) if r.get("platform") == native_platform]
    write()
    require(root == args.image.split("@", 1)[1] and len(candidates) == 1,
            "cannot bind capture to exact native image manifest")
    child = candidates[0]["digest"]
    bundle = out / "private-driver-evidence"
    node = "dedicated-staging-gpu-0"
    capture = run(str(binary), "gpu-cdi-capture", "--spec", str(spec), "--bundle", str(bundle),
                  "--node-id", node, "--platform", native_platform, "--root-digest", root,
                  "--image-digest", child, "--driver", driver, "--devices", device)
    captured = parse_json(capture)
    contract = json.loads((bundle / "contract.json").read_text())
    require(capture.returncode in (0, 2) and captured["cdi_digest"] == record["spec_digest"]
            and contract["cdi_digest"] == record["spec_digest"], "CDI hash/capture mismatch")
    require(all(sha(bundle / m["file"]) == m["sha256"] for m in contract["mounts"]),
            "captured byte digest mismatch")
    record["capture"] = {"exit": capture.returncode, "report": captured,
                         "verified_mount_digests": len(contract["mounts"])}
    projection = run(str(binary), "gpu-preflight", "--image", args.image,
                     "--contract", str(bundle / "contract.json"), "--bundle", str(bundle),
                     "--node-id", node, "--min-driver", args.min_driver, timeout=240)
    projected = parse_json(projection)
    require(projected.get("cuda_executed") is False, "unexpected static projection report")
    record["projection"] = {"exit": projection.returncode, "report": projected}
    write()

    negative = container(args.image, probe)
    no_gpu = parse_json(negative)
    negative_ok = ((negative.returncode == 2 and no_gpu.get("stage") == "dlopen") or
                   (negative.returncode == 1 and no_gpu.get("stage") == "cuInit(0)"
                    and no_gpu.get("cuda_error") == 100) or
                   (negative.returncode == 1 and no_gpu.get("stage") == "no CUDA devices"))
    record["no_gpu_control"] = {"exit": negative.returncode, "probe": no_gpu, "expected": negative_ok}
    write()
    require(negative_ok, "no-GPU control was not established")

    positive = container(args.image, probe, device)
    output = positive.stdout.strip().splitlines()
    require(len(output) in (1, 2), "unexpected GPU probe output")
    gpu_result = json.loads(output[0])
    match = re.fullmatch(r"provider_sha256=([a-f0-9]{64})", output[1]) if len(output) == 2 else None
    actual = "sha256:" + match[1] if match else None
    cuda_hashes = {m["sha256"] for m in contract["mounts"]
                   if pathlib.PurePosixPath(m["destination"]).name == "libcuda.so.1"}
    cuda_hashes |= {a["source_sha256"] for a in captured.get("declared_cuda_aliases", [])}
    kernel_ok = (positive.returncode == 0 and gpu_result.get("status") == "PASS"
                 and gpu_result.get("kernel_result") == 42 and gpu_result.get("devices", 0) >= 1)
    same_provider = actual is not None and actual in cuda_hashes
    unchanged = record["spec_digest"] == sha(spec)
    record["gpu_container"] = {"exit": positive.returncode, "probe": gpu_result,
                               "provider_digest": actual, "provider_matches_capture": same_provider}
    record["cdi_unchanged"] = unchanged
    # A real kernel/provider match still does not upgrade an incomplete static projection.
    record["runtime_oracle_match"] = kernel_ok and same_provider and unchanged
    record["static_projection_complete"] = projection.returncode == 0 and projected.get("status") == "PASS"
    write()
    print(json.dumps({k: record[k] for k in ("runtime_oracle_match", "static_projection_complete")}))
    require(scan.returncode == 0 and record["runtime_oracle_match"],
            "independent scoped runtime oracle did not establish a match")
    # Do not silently treat a successful kernel as proof of a complete static model.
    if not record["static_projection_complete"]:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
