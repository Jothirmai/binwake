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
