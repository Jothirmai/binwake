# Experimental GPU runtime-mount preflight

## What it checks (and what it does not)

A GPU container may intentionally omit host NVIDIA driver libraries. An
image-only missing dependency is a failure of that **image-only** contract,
not proof of failure in a GPU deployment. Conversely, assuming an NVIDIA
runtime will inject all the required driver libraries is not proof of
compatibility.

`gpu-preflight` accepts an **operator-captured**, node-specific snapshot of
explicit read-only **file** mounts. It reuses Binwake's OCI integrity and
static ELF dependency/ABI engine, projects verified library bytes into
canonical destinations of the virtual image filesystem, and emits a
separate conditional verdict. Ordinary `check` behavior is unchanged.

- Require an expected node identity, fresh observation, immutable image root
  and exactly one matching selected native child (Linux AMD64 or ARM64).
- Require a caller-declared minimum driver version; compare numeric components,
  not strings. This is a declared policy, not a built-in CUDA compatibility
  table or proof of kernel driver compatibility.
- Require an explicit `libcuda.so.1` mount, verify each artifact's SHA-256,
  inspect its native machine class, ELF dynamic metadata, SONAME, and ABI.
- Use the same resolver to check dependencies and relocation imports after
  projection. A PASS requires the mounted `libcuda.so.1` to be traversed in
  the modeled startup graph. If it is only loaded later by `dlopen`, the
  result stays INCONCLUSIVE.
- Reject incomplete, stale or mismatched snapshots, unverified bytes,
  writable mounts, overlaps/duplicates, unknown mount ancestors and
  symlink targets. No image bytes or mount bytes are executed or extracted.
- Report image-only and projected outcomes separately. The projection's
  policy and contract hashes differ from normal image-only evidence. The
  wrapper report is not an ordinary signed/admission report.
- Do not treat this result as CUDA runtime success, GPU scheduling success,
  device accessibility, actual mount provenance, kernel/module compatibility,
  a full OCI hook/CDI or Kubernetes model, or general application health.
  The snapshot's completeness and authenticity are operator assertions.

## Capture from your authorized staging node

Use the exact image reference and static report for the expected node and
platform. Inspect the actual effective NVIDIA runtime/CDI configuration and
individual read-only library mount destinations with your existing authorized
runtime tooling; do not infer mounts from a container tag. Record the real
node unique identity, UTC observation time and node driver version (for
example, from an authorized `nvidia-smi --query-gpu=driver_version
--format=csv,noheader` invocation). Copy only the resolved regular library
files to a private evidence bundle, using simple filenames and SHA-256. Do
not publish proprietary driver library bytes. Do not include credentials
or unrelated host metadata.

The v1 model supports canonical file paths and only versioned NVIDIA library
names; symlink destinations, directory mounts, runtime changes to search
order/environment, device injection and arbitrary OCI hooks are not modeled.
Set `complete: true` only if the supplied file mounts and the image's
startup environment completely represent the selected **file-mount** model;
otherwise leave it false and preserve uncertainty. One contract per
materially different node and image. The validator does not authenticate a
snapshot itself; keep acquisition, file storage and invocation operator
controlled. Minimum-driver requirements must come from the actual workload
and your own compatibility policy, not this example.

Example (substitute actual digest, node identity, observation time and
observed version; the placeholder hashes below are not valid evidence):

```json
{
  "schema_version": 1,
  "root_digest": "sha256:ROOT_DIGEST",
  "image_digest": "sha256:SELECTED_CHILD_DIGEST",
  "platform": "linux/amd64",
  "node_id": "node-uid",
  "observed_at": "2026-12-31T00:00:00Z",
  "driver_version": "550.54.14",
  "complete": true,
  "mounts": [{
    "destination": "/usr/lib/x86_64-linux-gnu/libcuda.so.1",
    "file": "driver-libcuda",
    "sha256": "sha256:FILE_DIGEST",
    "read_only": true
  }]
}
```

```sh
binwake gpu-preflight --image "$IMAGE_AT_DIGEST" \
  --contract gpu.json --bundle private-driver-evidence \
  --node-id "$EXPECTED_NODE_ID" --min-driver "$WORKLOAD_MINIMUM_DRIVER" \
  --max-age 1h > gpu-preflight.json
```

Use `--layout DIR` for an existing immutable OCI layout instead of an image
reference. The root digest is then the hash of its index bytes. The selected
child digest must match the independently recorded image manifest. Exit
codes: 0 conditional projected static PASS; 1 confirmed modeled violation;
2 incomplete/unsupported evidence. All reports have `cuda_executed: false`.

## Separate native CUDA smoke test

On an **authorized trusted** staging runtime, build the small
`scripts/cuda-smoke.c` probe against the intended distribution's libc and
run it in the actual target container/node context, under the same GPU
injection configuration and a bounded timeout:

```sh
cc -O2 -Wall -Wextra -Werror scripts/cuda-smoke.c -o cuda-smoke -ldl
timeout 15s ./cuda-smoke
```

The probe uses the native driver API to call `cuInit(0)`,
`cuDeviceGetCount`, and `cuDriverGetVersion`. It returns INCONCLUSIVE when
the driver library is unavailable. Do not run it on untrusted code. A
successful probe is limited to those calls on the observed node: it is not
a functional inference/compute workload test. Keep the output with the
actual deployment, image and node evidence without embedding device secrets.

## Reproducible validation

```sh
CGO_ENABLED=0 go build -o binwake ./cmd/binwake
python3 scripts/verify-distro-loader.py ./binwake --output native-loader.json
python3 scripts/verify-gpu-preflight.py ./binwake gpu-fixtures.json
```

The distro oracle compiles trusted C source with each distro's own toolchain
and executes only these controls natively: present provider, missing provider,
and required symbol removed. It independently compares loader exit and
diagnostic with the static scanner on the exact compiled ELF bytes. This is
not a claim about all distro loader behavior: it uses explicit dependency
paths, $ORIGIN RUNPATH searches and libc-free startup controls.

The GPU projection suite compiles mock DSOs with the CUDA driver SONAME,
not NVIDIA GPU code. It tests a correct provider, removed symbol, wrong ELF
machine, insufficient declared driver, tampered bytes, missing/incomplete,
stale, node/image mismatch, unsafe destination, writable mount, wrong SONAME
and a driver not traversed by the startup graph. A
separate native mock-loader control confirms the correct and missing-symbol
fixture behavior. Real NVIDIA driver/device initialization requires access
to actual GPU hardware and remains a separate stage.

The validation workflow covers Ubuntu, Debian and Alpine on native AMD64
and ARM64 runners, recording the pulled immutable base reference and actual
loader SHA-256; the mock GPU projection runs on both native architectures.
Workflow execution and outcomes must be verified separately; the existence
of a workflow is not evidence that its checks passed.

### NVIDIA CDI inventory and explicitly declared plugin roots (experimental)

Capture from a trusted, locally generated NVIDIA Toolkit CDI specification:
```sh
binwake gpu-cdi-capture --spec /var/run/cdi/nvidia.yaml --bundle ./gpu-evidence \
  --node-id NODE --platform linux/amd64 --root-digest sha256:ROOT \
  --image-digest sha256:CHILD --driver 550.54.14 --devices nvidia.com/gpu=0
```
Use actual observed node identity, driver version and immutable image digests.
Capture reads common edits and selected device edits only; it copies bounded
regular read-only driver files, records byte and CDI spec digests, and writes
a private capture directory. It never runs hooks or follows final symlinks.
Unmodeled mounts, environment, hooks, device nodes, missing evidence and
other runtime edits leave the contract INCONCLUSIVE. Real generated CDI
specs can contain all of these; capture is not equivalent to an effective
OCI runtime configuration and a partial bundle must not be promoted to
complete manually to manufacture a PASS. Restrict capture to authorized
node-local evidence; do not publish proprietary driver bytes.

```sh
binwake gpu-preflight --image IMAGE@sha256:DIGEST \
  --contract gpu-evidence/contract.json --bundle gpu-evidence \
  --node-id NODE --min-driver 535.104.05 \
  --plugins /app/native-plugin.so --plugin-loader /lib64/ld-linux-x86-64.so.2
```
Plugin inputs are explicit independent native dependency roots. This models
their bounded DT_NEEDED/ABI graph, not arbitrary runtime-selected dlopen
paths, dlsym, process symbol interposition, driver API calls, or GPU hardware.
An unmodeled host symbol is INCONCLUSIVE.

The official NVIDIA image workflow compares two CPU commands against static
inspection of immutable NVIDIA CUDA image digests. It does not certify CUDA
execution. Native CUDA smoke tests still require actual GPU hardware.

A real Toolkit 1.20.3 generated CDI document has now been captured on
Tesla T4 hardware; see [validation evidence](gpu-validation-evidence.md).
The capture report distinguishes the raw number of mount/hook declarations,
bytes actually captured, and a narrowly recognized same-directory versioned
CUDA provider alias declared by a NVIDIA create-symlinks hook.
The alias is explicitly **declared**, not applied. Even when its target
bytes are captured, the presence of hooks leaves the contract incomplete.

### Same-host CDI / CUDA kernel oracle (staging only)

For the next validation stage, `scripts/verify-nvidia-toolkit-runtime.py`
requires a dedicated, authorized Linux host with one physical NVIDIA GPU,
Docker with CDI already enabled, NVIDIA Container Toolkit, and a trusted
locally generated spec registered with the local Docker daemon. It does not
install drivers, change daemon configuration, or use privileged containers.
Build `scripts/cuda-kernel-smoke.c` using a compiler compatible with the
target container's libc (the native probe uses the Driver API and PTX, not
the CUDA SDK):

```sh
cc -O2 -Wall -Wextra -Werror scripts/cuda-kernel-smoke.c -o cuda-kernel-smoke -ldl
python3 scripts/verify-nvidia-toolkit-runtime.py \
  --binary ./binwake --spec /var/run/cdi/nvidia.yaml \
  --image nvidia/cuda@sha256:0f6bfcbf267e65123bcc2287e2153dedfc0f24772fb5ce84afe16ac4b2fada95 \
  --probe ./cuda-kernel-smoke --output ./private-runtime-evidence \
  --min-driver "$WORKLOAD_MINIMUM_DRIVER"
```

The script verifies the image's native manifest, captures the actual CDI
spec and driver file digests, runs a no-device negative control, then uses
Docker's CDI device request to run one actual GPU kernel. It verifies the
returned value (42) and compares the loaded CUDA provider's in-container
SHA-256 with the captured provider/declared alias SHA-256. The mounted probe
is not part of the immutable image scanned by Binwake; the image-only check
covers `/bin/true` rather than the external probe. An oracle match does not
override an incomplete static projection: the script returns exit 2 when
static GPU projection remains inconclusive, even if the kernel passes.
Keep the runtime report and driver bundle private; only publish explicitly
reviewed, scoped metadata and results.

This harness has been compiled/syntax-checked and its no-driver control has
been exercised in a CPU-only environment. It has **not yet** been executed
end-to-end on a CDI-enabled physical GPU host.
