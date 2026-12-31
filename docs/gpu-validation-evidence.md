# Scoped GPU and native loader validation evidence

Experimental branch; not a claim of deployment readiness or NVIDIA endorsement.
Source commit `fe290364ae74a0e3db4b2b3099fd4afe254838a1`.

## Physical NVIDIA GPU smoke test (2026-12-31)

Free Google Colab T4 runtime. Compiled the pinned repository's
`scripts/cuda-smoke.c` with `cc -O2 -Wall -Wextra -Werror ... -ldl`.
Source SHA-256 `7c16f5736897b3e9c883f5da323cb3da68236b2f8f8bd6951c0f7a369370e91e`.
The runtime-reported results were:

- NVIDIA Tesla T4; driver 580.82.07; 15360 MiB reported memory.
- Probe exit 0: `{"status":"PASS","devices":1,"cuda_driver_api_version":13000}`.
- PyTorch CUDA 13.0 GPU kernel arithmetic over 4096 int64 elements; sum
  25163776 matched the expected result; explicit GPU synchronization succeeded.
- 2026-12-31T10:04:37.538463+00:00.
- Neither Docker nor `nvidia-ctk` was available in the Colab runtime. This
  proves the native CUDA smoke probe on real GPU hardware, not that the
  projected GPU file-mount model matches a real NVIDIA Toolkit container.
  The notebook is kept private; no driver bytes were published.

## Native differential testing

[CI evidence and downloadable artifacts](https://github.com/Jothirmai/binwake/actions/runs/52944512382).
36 compiler-generated ELF controls: Ubuntu 24.04, Debian Bookworm and Alpine
3.22 on native AMD64 and ARM64, with absolute DT_NEEDED and ORIGIN RUNPATH
lookup. Positive label means actual injected startup defect.

| Classification | Count |
|---|---:|
| True positive | 24 |
| True negative | 12 |
| False positive | 0 |
| False negative | 0 |
| Inconclusive | 0 |

Observed 0/12 false positives and 0/24 false negatives **only in those
controlled fixtures**. Do not extrapolate these to a production error rate.
Reproduce the tally using `scripts/summarize-loader-oracle.py` after extracting
the loader artifacts into directories named `loader-*`.

Mock GPU projection and CDI capture controls also pass on both architectures:
correct and missing-symbol libraries, architecture and driver-policy failures,
tampered and stale evidence, unsupported mounts, explicit plugin graph,
missing plugin host symbol (inconclusive), selected CDI device, unmodeled
hook, unknown device and writable mount. Real native dlopen positive/negative
controls use a **mock** library. The negative host-symbol case intentionally
remains INCONCLUSIVE, not a false PASS.

## Official NVIDIA CUDA images

[First run](https://github.com/Jothirmai/binwake/actions/runs/52944512562):
actual CPU execution of /bin/true and /bin/bash --version on two immutable
official images. CUDA 12.8.1 Ubuntu 24.04: both static PASS matched native
exit 0. CUDA 12.4.1 Ubuntu 22.04: both native exits 0, but static
INCONCLUSIVE because the ld.so.cache has a minimum kernel requirement.
The rerun explicitly declares the native oracle's Docker host kernel; this
is justified for this test, not a default for production deployment.

No GPU workload in the NVIDIA images was executed in GitHub Actions.
No external engineering team adoption has been verified.

[Kernel-aware rerun](https://github.com/Jothirmai/binwake/actions/runs/52945142793)
(on commit `0d440ed3ac2e121ea8da666a935a8793a2595256`):
both native image jobs passed, with the oracle's observed Linux 7.0.0
kernel explicitly supplied. All 4/4 scoped CPU commands matched native exit 0.

| Image | Immutable digest | Native and scanner controls |
|---|---|---|
| CUDA 12.4.1 base / Ubuntu 22.04 | sha256:0f6bfcbf267e65123bcc2287e2153dedfc0f24772fb5ce84afe16ac4b2fada95 | 2/2 matched |
| CUDA 12.8.1 base / Ubuntu 24.04 | sha256:133c78a0575303be34164d0b90137a042172bdf60696af01a3c424ab402d86e2 | 2/2 matched |

These are limited command-level checks with no GPU allocated on CI.
The first run's two inconclusive results remain recorded above.
The controlled native fixture matrix excludes these four positive-only
image commands and includes neither mock GPU policy cases nor the real
GPU smoke test, because the scopes and oracles differ.

[Full regression CI](https://github.com/Jothirmai/binwake/actions/runs/52944512397)
passed all applicable jobs (release was intentionally skipped).

## Genuine NVIDIA Container Toolkit CDI inventory (2026-12-31)

A second free Colab Tesla T4 session ran the official NVIDIA Container Toolkit
CLI **1.20.3**, commit `1f7f78de3121d9ac306e3edb700245b2b4fd717b`,
extracted from the official NVIDIA package index. Package SHA-256:
`4c71bb7336a2730a039ee87ed70e518fa004474b73fceaa8be95d04c9920b79c`.
The initial generator attempt was inconclusive because the managed environment
uses nonstandard driver-library paths. Loading the actual CUDA/NVML DSOs and
inspecting the process maps showed `/usr/lib64-nvidia`. Passing that observed
directory with the documented `--library-search-path` flag produced a genuine
CDI document (generator exit 0). No driver aliases were manufactured.

- Tesla T4 driver 580.82.07; CDI schema 0.5.0, kind `nvidia.com/gpu`.
- 48 common mount declarations, 2 common environment entries, 3 common device
  nodes and 6 common createContainer hooks; 3 declared device names, including
  aliases for the same physical device. Selected `nvidia.com/gpu=0`.
- CDI byte SHA-256:
  `ae81d6f475a30574d837944a435ab4ecfe5b86a55313666e4b4045ddf1ca994b`.
- Real versioned driver path `/usr/lib64-nvidia/libcuda.so.580.82.07`;
  declared hook `create-symlinks` maps it to `libcuda.so.1`. Other hooks
  include `enable-cuda-compat`, `update-ldcache`, and device/profile operations.
- Built exact Binwake commit `9d6a30860f0962f68d4f40d815a5c4c9800b16a6`
  using the checksum-verified Go 1.27.5 distribution. Build exit 0.
- `gpu-cdi-capture` successfully captured 26 actual driver library mounts,
  totaling 247,000,920 bytes. The actual CDI byte hash and all 26 captured
  library byte hashes matched independently computed SHA-256 values.
- The capture correctly returned **INCONCLUSIVE (exit 2)**: the versioned
  runtime alias has not been applied; unmodeled hooks, devices, environment,
  omitted/oversized mounts and loader cache prevent a complete projection.
- Colab does not provide Docker, Podman, nerdctl or runc; both exposed cgroup
  filesystem mounts are read-only. No attempt was made to disable safeguards or
  simulate the missing OCI execution. This is genuine Toolkit inventory
  integration evidence, NOT end-to-end GPU container validation.

The notebook remains private and the free runtime was released. No proprietary
driver binaries, GPU UUIDs or raw node identifiers were published.
