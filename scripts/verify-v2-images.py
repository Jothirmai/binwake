#!/usr/bin/env python3
"""Opt-in read-only checks of pinned public OCI images; never run image code."""
import argparse
import json
import os
import pathlib
import subprocess
import time

CASES = (
    ("calico-bad", "linux/arm64", "docker.io/calico/istio-ztunnel@sha256:5e5f9bef82e16e38833ddd37f92d14bcb232c7538e237cb87362380331294ea5", 1, "ARCH_MISMATCH"),
    ("calico-good", "linux/arm64", "docker.io/calico/istio-ztunnel@sha256:067c56226281b6324e2ab8a1716bce3b1d04ee9949704244e6a2a55a53b3f862", 0, "STARTUP_DEPENDENCIES_MATCH"),
    ("minideb-bad", "linux/amd64", "docker.io/bitnami/minideb@sha256:e9e96c13cfec9f22f932d616c3fe0c2f843227ba118b205cd1e8959c97e9848c", 1, "ARCH_MISMATCH"),
    ("minideb-good", "linux/amd64", "docker.io/bitnami/minideb@sha256:b7079b39e68eec9d784ac6eddcc1dbde7fd7f2084db7bb46a109ae3e5a623036", 0, "STARTUP_DEPENDENCIES_MATCH"),
)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=pathlib.Path)
    parser.add_argument("output", type=pathlib.Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    outcomes = []
    for name, platform, image, expected, code in CASES:
        report = args.output / (name + ".json")
        start = time.monotonic()
        cmd = [str(args.binary.resolve()), "check", "--dependencies",
               "--shell-delegation", "--platform", platform,
               "--require-platforms", platform, "--format", "json", image]
        with report.open("w") as out:
            process = subprocess.Popen(cmd, stdout=out)
            _, status, usage = os.wait4(process.pid, 0)
            process.returncode = os.waitstatus_to_exitcode(status)
        data = json.loads(report.read_text())
        findings = [f["code"] for r in data["results"] for f in r["findings"]]
        row = dict(name=name, platform=platform, digest=data.get("root_digest"),
                   status=data["status"], exit_code=process.returncode,
                   expected_exit=expected, expected_finding=code,
                   findings=findings, elapsed_seconds=round(time.monotonic()-start, 3),
                   peak_rss_kib=usage.ru_maxrss,
                   matched=process.returncode == expected and code in findings)
        outcomes.append(row)
        print(json.dumps(row), flush=True)
    summary = dict(method="One sequential cold-process registry inspection per immutable image; wall time includes registry transfer. Peak RSS is Linux wait4 ru_maxrss in KiB.",
                   results=outcomes)
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2)+"\n")
    return 0 if all(row["matched"] for row in outcomes) else 1


if __name__ == "__main__":
    raise SystemExit(main())
