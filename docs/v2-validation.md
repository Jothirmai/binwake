# Binwake v2 validation

The development branch extends the existing v1 architecture checks. All
inspection remains static; no container payload is executed.

## Native compiled ELF controls

`scripts/verify-native-elf.sh` compiles a tiny shared library with a GNU
version-definition table and a native client linked against its version. It
constructs three OCI layouts and scans them without running the client:

| Control | Expected |
| --- | --- |
| Correct library with requested GNU version | PASS |
| Replacement library with incompatible GNU version | FAIL: LIBRARY_VERSION_MISMATCH |
| Library absent | FAIL: LIBRARY_MISSING |

CI runs these controls on native AMD64 and ARM64 Linux runners. The AMD64
controls passed locally. The local Go test suite also includes cache,
transitive dependency, RPATH/RUNPATH, musl-path, malformed metadata, shell and
required-platform controls.

## Pinned public registry images

Run the four immutable positive and negative controls from the v1 evidence,
now with dependency, shell-delegation and required-platform checks enabled:

```sh
python3 scripts/verify-v2-images.py ./binwake docs/evidence/v2
```

See [recorded results and timings](evidence/v2/summary.json). Wall time includes
registry transfer and is not a pure scanner performance measurement. Peak RSS
is the Linux per-process high-water mark. A static PASS is not a runtime test.

## Alpine musl multi-platform control

The additional public Alpine 3.23 OCI index was first resolved to an immutable
digest and then inspected again by digest using the v2.0.0 candidate binary:

`docker.io/library/alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2`

```sh
binwake check --dependencies --shell-delegation \
  --require-platforms linux/amd64,linux/arm64 --format json \
  docker.io/library/alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
```

Both selected Linux AMD64 and ARM64 results were PASS; explicitly identified
non-runtime artifacts and out-of-scope architectures were SKIPPED. See
[complete pinned report](evidence/v2/alpine-both.json). This confirms the modeled
musl startup-chain behavior for this immutable image, not arbitrary musl
configurations or runtime success.

## Local synthetic benchmark

```sh
go test ./internal/binwake -run '^$' -bench '^BenchmarkDependencyScan$' \
  -benchmem -benchtime=1s -count=3
```

The fixture contains one AMD64 executable and a chain of 32 synthetic shared
objects, scanned from a local OCI layout. [Raw results](evidence/v2/benchmark.log)
are a three-run microbenchmark on one Linux AMD64 environment. The median
observations were approximately 0.97 ms/op in legacy mode and 1.04 ms/op with
dependency checks, with 1.36 MB and 1.41 MB allocated per operation respectively.
These are workload-specific observations, not production latency guarantees.
