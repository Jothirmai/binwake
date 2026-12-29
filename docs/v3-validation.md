# Startup contract validation

The seven-phase implementation included in v2.0.0 was evaluated against the
[contract guide](startup-contract.md). It is not a substitute for
native runtime smoke tests. The following evidence records the development validation.

## Checks and reproduction

```sh
go mod verify
go vet ./...
go test -race -shuffle=on -count=3 -cover ./...
go test ./internal/binwake -run '^$' -fuzz FuzzInspectABI -fuzztime 10s -parallel 2
go test ./internal/binwake -run '^$' -fuzz FuzzArchive -fuzztime 10s -parallel 2
go test ./internal/binwake -run '^$' -fuzz FuzzDeployment -fuzztime 10s -parallel 2
bash scripts/build-release.sh v3.0.0-dev
(cd dist && sha256sum -c checksums.txt)
bash scripts/smoke-contract.sh ./binwake
BINWAKE_NATIVE_ORACLE=1 bash scripts/verify-native-elf.sh ./binwake
```

The CI matrix runs tests, race checks and parser fuzzers on native Linux AMD64
and ARM64, builds both release executables, runs the native compiled controls
and HTTPS admission smoke test, and runs a smaller deterministic fixture
benchmark. The action-smoke job exercises registry checks, ABI/scope options
and report conversion. See [race evidence](evidence/v3/race.log) and [fuzz
evidence](evidence/v3/fuzz.log) from the local AMD64 development run.

Test cases include malformed and oversized metadata, symlinks, root and
directory modes, exact whiteout removal evidence, explicit wrong CPU levels,
native libraries inside JAR/WAR, fat JAR uncertainty, declared plugins,
rendered YAML/JSON and strict user context, immutable digest mismatch,
report comparison, signature tampering, required check/platform policy,
and fail-closed admission for mutable or unverified images.

## Native compiled controls

The test harness compiles source locally with the native system compiler.
It builds four library variations, uses the system native loader, and
constructs immutable OCI layouts. The optional oracle executes **only**
the locally compiled trusted test programs using the system loader with
the selected fixture library. Binwake never executes these or other image
payloads; the independent oracle confirms the controlled failure mode.

| Case | Native oracle | v2 checks | New ABI check | Tare standalone OCI scan | CST configured tar tests |
|---|---|---|---|---|---|
| Correct library | Pass | Pass | Pass | Pass | Pass |
| Wrong GNU version | Fail | Fail | Fail | Pass | Pass |
| Missing library file | Fail | Fail | Fail | Fail | Fail |
| Required symbol removed, version retained | Fail | Pass | Fail | Pass | Pass |

A second native executable uses a COPY relocation to a versioned global
variable. The correct provider passes; the missing symbol fails. Treating
the executable's COPY storage as its own provider would miss that error.
See [native compiler and oracle log](evidence/v3/native-oracle-amd64.log) and
[competitor measurements](evidence/v3/native-benchmark-amd64.json).

These are controlled cases, not a blanket product ranking. Tare's standalone
library scanner and CST's explicitly configured file tests have different
goals. CST can run additional tests with a runtime; these were not run.
Tare also has other modes and tests not measured here.

## Generated structural OCI benchmark

```sh
python3 scripts/benchmark-contract.py --binwake ./binwake \
  --tare /path/to/tare --tare-commit b17f0ecdea503b39163d83d6a5f6e10a4803d779 \
  --cst /path/to/container-structure-test --cst-commit 875db30c6e599f4bc4e6345998b194b56335b385 \
  --repeat 8 --output contract-benchmark.json
```

Fourteen fault/control families, two declared platforms, eight uniquely
marked layers for each: 224 cases. These are intentionally minimal structural
ELF fixtures, not 224 independent production images. No target payload is
executed. Binwake is scored against the predeclared selected static
contract labels. Tare is run on the same OCI layouts in offline scan mode
with explicit path and platform. Google Container Structure Test is run
on an equivalent Docker archive using its tar driver with configured
`/app` existence and executable-bit checks, plus expected library-path
existence for the relevant dependency controls. It is not a comparison
against every possible custom assertion or runtime configuration.

The [benchmark summary and case-file index](evidence/v3/contract-benchmark.json)
links to four JSON shards which together include each
unique layout index hash, fault family, platform, expected contract label,
actual exit, report summary, timing and child-process RSS. The native
compiled controls above are the more meaningful ABI comparison, because
minimal structural fixtures do not have ordinary compiler-generated
section/symbol tables. The competitor outcomes in the generated suite are
differences in selected contract coverage, not general false-negative rates.

Elapsed times are cold process invocations on one AMD64 environment,
including process spawn, local file access and output. Child peak RSS
from wait4 can include the pre-exec Python process baseline; it is not a
precise scanner-only memory comparison. Do not infer production image
latency or general speed superiority from this suite.

## Verified layer cache

```sh
go test ./internal/binwake -run '^$' -bench BenchmarkVerifiedLayerCache \
  -benchmem -benchtime=300ms -count=3
```

[Raw benchmark](evidence/v3/cache-benchmark.log) measures repeated local
OCI layout scans with a shared compressible data layer, cold versus a
pre-populated in-process verified metadata cache. This is a deliberately
cache-friendly microbenchmark, not cross-run or remote registry speed.
A correctness control checks that cached layers still consume resource
budgets and that serial and parallel reports match.

## Registry controls

```sh
python3 scripts/verify-v3-images.py ./binwake registry-evidence
```

See [pinned registry report summary](evidence/v3/registry/summary.json).
The five immutable references include known wrong and corrected Calico
and Bitnami architecture cases plus the two selected native children of
a pinned Alpine multi-platform image. Both loader/ABI and architecture
checks are exercised. A network failure or unsupported metadata must not
be relabeled compatible. Real image scans are read-only and do not execute
the content.

## Attestation and deployment limits

Local end-to-end smoke tests use generated Ed25519 keys, digest and policy
verification, passing and denied AdmissionReviews, and an actual loopback
TLS webhook. The test code and fixture run are reproducible without a
Docker daemon. The external Cosign registry workflow and live Kubernetes
installation are documented integrations, not executed here. GitLab,
Jenkins and Azure examples are not hosted integration runs. No additional
CPU architectures or general application/runtime correctness are claimed.
