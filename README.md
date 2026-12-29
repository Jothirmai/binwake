# Binwake

**Catch container startup incompatibilities before deployment.**

A container image can build successfully and have valid metadata, yet still
contain an executable for the wrong CPU architecture or a missing dynamic
loader. Binwake checks the actual executable and its startup chain against the
image's declared platform, without executing target code or requiring a
Docker daemon or emulator.

Binwake is an open-source, daemonless, read-only startup compatibility gate
written in Go. It supports registry images and offline OCI artifacts and
returns machine-readable evidence for CI/CD.

[Marketplace](https://github.com/marketplace/actions/binwake) · [Download v2.0.0](https://github.com/Jothirmai/binwake/releases/tag/v2.0.0) · [Quick start](#quick-start) · [Benchmarks](#benchmark-startup-validation-on-github-actions) · [Real-world evidence](#real-world-validation) · [Release notes](docs/releases/v2.0.0.md)

## Benchmark: startup validation on GitHub Actions

Binwake v2.0.0 compared with **[Google Container Structure Test](https://github.com/GoogleContainerTools/container-structure-test/tree/v1.22.1)** (v1.22.1) and
**[Datadog Tare](https://github.com/DataDog/tare/tree/v0.2.0)** (v0.2.0) on controlled Linux container images using
`ubuntu-latest` runners, 29 December 2026. These tools solve different problems:
Binwake checks static startup compatibility, Container Structure Test (CST)
executes configured commands, and Tare checks image files and policies.

### Registry-to-result wall-clock time

Median seconds across three standard trials on correctly labelled AMD64 images.
Each comparator is paired with the Binwake measurement from its own runner.

| Compressed image size (approx.) | Binwake (CST run) | CST + Docker pull | Binwake (Tare run) | Tare + OCI acquisition |
| --- | ---: | ---: | ---: | ---: |
| 10.7 MiB | 0.051 s | 0.355 s | 0.051 s | 0.071 s |
| 100.7 MiB | 0.233 s | 1.820 s | 0.324 s | 0.315 s |
| 350.8 MiB | 0.758 s | 6.889 s | 0.748 s | 0.708 s |

**Key observations:** on the largest fixture, CST's configured Docker-pull
and command-test workflow took **9.09× as long** as Binwake (6.889 s vs
0.758 s). In a separate wrong-architecture trial on a 350.86 MiB synthetic
fixture, Binwake reported `ARCH_MISMATCH` in **0.759 s**. It detected **12/12**
injected architecture mismatches and recorded a median of **0 B** client-accounted
writes in each primary good-image comparison. Tare was slightly faster
than Binwake in the medium and large paired registry trials.

These measurements compare configured workflows, not equivalent functionality
or universal performance. The registry was local to the runner; public-registry
network transfer is not represented by these timings. See [detailed benchmark
results](#detailed-benchmark-results) for memory, disk accounting, control
counts, warm-cache results, commands and evidence provenance.

## Quick start

Add this step after building and pushing your candidate image, before
promoting its digest to deployment. The dependency and ABI checks below are
opt-in; remove those two inputs to use the default startup check.

```yaml
- name: Check multi-platform startup before deployment
  uses: Jothirmai/binwake@v2.0.0
  with:
    image: registry.example.com/team/app@${{ steps.build.outputs.digest }}
    require-platforms: linux/amd64,linux/arm64
    dependencies: 'true'
    abi: 'true'
```

Pin the action to the reviewed release commit SHA for production supply-chain
hygiene. See the [startup contract guide](docs/startup-contract.md),
[CI integrations](docs/ci-integrations.md) and
[competitive coverage](docs/competitive-validation.md) for policy examples and
precise limitations. To try a pinned public image without modifying an
existing deployment pipeline, see [the standalone trial workflow](#try-binwake-without-changing-your-release-pipeline).

## Real-world validation

Binwake reproduced previously reported deployment-breaking defects in three
public container projects by inspecting immutable image manifests and their
native startup chains.

| Public issue | Declared platform | Actual ELF architecture | Evidence |
| --- | --- | --- | --- |
| [Calico #13183](https://github.com/projectcalico/calico/issues/13183) | linux/arm64 | amd64 (`/usr/bin/ztunnel`) | [ARCH_MISMATCH](docs/evidence/calico-issue-exact.json) |
| [Bitnami Minideb #241](https://github.com/bitnami/minideb/issues/241) | linux/amd64 | arm64 (`/usr/bin/bash`) | [ARCH_MISMATCH](docs/evidence/minideb-bad.json) |
| [LiteLLM #47887](https://github.com/BerriAI/litellm/issues/47887) | linux/arm64 | amd64 (`/usr/bin/busybox`, script interpreter) | [ARCH_MISMATCH](docs/evidence/litellm.json) |

The pinned bad and corrected Calico and Bitnami controls were also checked
with the v2 scanner and matched all four expected outcomes
([v2 validation results](docs/evidence/v2/summary.json)). The exact reported
Calico and LiteLLM reproductions above were recorded with v1.0.0; LiteLLM
required a larger explicit inspection budget. These are verified packaging
and startup defects, not claims of newly discovered CVEs.

See [validation evidence and reproduction commands](docs/validation.md) for
immutable digests, corrected controls, and the complete reports.

## Why Binwake?

| Validation question | Appropriate check |
| --- | --- |
| Does the image have the expected files, permissions and metadata? | Container structure and image policy tests |
| Does the declared platform match the actual startup executable, interpreter and loader? | Binwake's static startup check |
| Are selected shared libraries, GNU symbol versions and declared CPU requirements compatible? | Binwake's opt-in dependency and ABI checks |
| Does the application actually start and behave correctly? | Native runtime and application smoke tests |
| Does the image contain known vulnerabilities? | Vulnerability scanners |

These are complementary checks. Binwake does not replace runtime tests or
security scanners.

### How it works

```text
Registry image / OCI artifact
  -> Verify content digests and reconstruct the final filesystem view
  -> Resolve the configured executable, symlinks and interpreters
  -> Inspect ELF headers and optionally native dependencies and ABI evidence
  -> PASS (0), FAIL (1), or INCONCLUSIVE (2)
```

Static checks are bounded and read-only. Unsupported or incomplete
inspection does not silently establish compatibility.

## Detailed benchmark results

### Resource usage: median peak RSS and accounted writes

All values are from the same primary good-image trials above; RSS is in MiB.
Writes are measured bytes (client and, where applicable, Docker daemon separately).

| Workflow | Image target | Peak client RSS (MiB) | Client writes (B) | Daemon writes (B) |
| --- | ---: | ---: | ---: | ---: |
| Binwake (CST run) | 10 MiB | 12.16 | 0 | N/A |
| CST + Docker pull | 10 MiB | 28.88 | 0 | 13,402,112 |
| Binwake (Tare run) | 10 MiB | 12.89 | 0 | N/A |
| Tare + OCI acquisition | 10 MiB | 13.38 | 23,261,184 | N/A |
| Binwake (CST run) | 100 MiB | 15.04 | 0 | N/A |
| CST + Docker pull | 100 MiB | 28.85 | 0 | 161,812,480 |
| Binwake (Tare run) | 100 MiB | 15.78 | 0 | N/A |
| Tare + OCI acquisition | 100 MiB | 13.63 | 212,049,920 | N/A |
| Binwake (CST run) | 350 MiB | 15.41 | 0 | N/A |
| CST + Docker pull | 350 MiB | 28.95 | 0 | 688,566,272 |
| Binwake (Tare run) | 350 MiB | 16.14 | 0 | N/A |
| Tare + OCI acquisition | 350 MiB | 14.75 | 736,477,184 | N/A |

CST's corresponding median sampled daemon peak RSS was 168.74, 169.56 and
232.19 MiB. The daemon baseline includes pre-existing memory; it must not be
added to client peak RSS as if the two peaks necessarily occurred simultaneously.
A zero measured client-write count is not a claim of zero physical disk I/O in
every environment or mode.

### Architecture mismatch controls

The fixtures contain real static Go executables with independently verified ELF
machine fields. Both declared AMD64 and ARM64 positive and negative controls
were used for static checks. CST runtime tests were restricted to native AMD64.

| Workflow | Correct controls accepted | Wrong-architecture controls rejected | Result type |
| --- | ---: | ---: | --- |
| Binwake registry | 12/12 | 12/12 | Static `ARCH_MISMATCH` |
| CST + Docker pull | 9/9 | 9/9 | Runtime command failure |
| Tare + OCI acquisition | 12/12 | 0/12 | Image file-policy result; architecture checking not scored |

Tare was configured to inspect the executable's presence and permissions, not
to determine ELF machine compatibility. Its successful results on mismatched
images are not classified as Tare bugs or false negatives for its advertised
scope. CST provides useful runtime assurance and complements static checks.

<details>
<summary>Offline and warm-cache measurements, configuration, and limitations</summary>

**Existing local OCI layout (no registry acquisition).**

| Image target | Binwake time / RSS / writes | Tare time / RSS / writes |
| --- | --- | --- |
| 10 MiB | 0.041 s / 12.14 MiB / 0 B | 0.051 s / 6.00 MiB / 12,001,280 B |
| 100 MiB | 0.213 s / 15.14 MiB / 0 B | 0.193 s / 8.75 MiB / 106,377,216 B |
| 350 MiB | 0.463 s / 15.89 MiB / 0 B | 0.413 s / 9.38 MiB / 368,537,600 B |

**Repeat invocation without clearing Docker images.** These are individual
warm-control observations, not replicated medians.

| Image target | Binwake (CST run) | CST | Binwake (Tare run) | Tare registry |
| --- | ---: | ---: | ---: | ---: |
| 10 MiB | 0.041 s | 0.201 s | 0.051 s | 0.072 s |
| 100 MiB | 0.242 s | 0.205 s | 0.313 s | 0.308 s |
| 350 MiB | 0.749 s | 0.254 s | 0.737 s | 0.738 s |

**Test commands and configuration.** The registry pull, command execution and
required image acquisition are included in wall-clock time; installation is
excluded. Registry traffic is served over loopback, not a public internet
connection. Variables below refer to the fixture digest, declared platform and
scratch paths; the loopback registry is configured as insecure for Docker.

```sh
binwake check --platform "$platform" --format json "$ref"

docker pull --platform "$platform" "$ref" &&
  container-structure-test test --image "$ref" --config cst.yaml

# Tare consumes an OCI layout; measure the acquisition step as well.
crane pull --insecure --format=oci --platform "$platform" "$ref" "$layout" &&
  tare check -i "$layout" --platform "$platform" tare.yaml

# Offline: compare against the same pre-existing OCI layout.
binwake check --layout "$layout" --platform "$platform" --format json
tare check -i "$layout" --platform "$platform" tare.yaml
```

CST configuration:

```yaml
schemaVersion: "2.0.0"
commandTests:
  - name: startup
    command: /app
    expectedOutput: ["benchmark-ok"]
    exitCode: 0
```

Tare configuration:

```yaml
schema_version: 1
files:
  - path: /app
    executable_by: any
scan:
  - path: /app
```

**Measurement methodology.** Fixtures are seeded incompressible payloads
distributed across layers plus a real executable. Actual compressed layer sizes
were 10.65–10.71, 100.69–100.75 and 350.80–350.86 MiB. Each primary native
good/bad case has three standard repetitions; reverse-direction static
controls have one repetition per size. Docker images and scratch files were
cleared before standard trials, but general OS page caches were not fully
reset. No persistent Binwake cache was enabled. Peak client RSS is GNU time
maximum resident set size, not aggregate process-tree memory. Client writes
are GNU time filesystem output blocks × 512; daemon writes are separately
accounted cgroup I/O deltas. Logs are captured in tmpfs.

**Evidence.** GitHub-hosted runner label `ubuntu-latest`, runner image
`ubuntu26` version `20261214.36.1`, two logical CPUs. Tare comparison run
52423176225 used AMD EPYC 9V74 (10/100 MiB) and 9V45 (350 MiB).
Corrected CST comparison run 52423881238 used AMD EPYC 9V45 for all three
sizes. Original CST trials with a loopback registry TLS mismatch were
excluded; the corrected run configured the insecure registry and classic
Docker storage. Docker version 29.4.2 and OCI acquisition helper version
0.22.1 were recorded. The released Binwake v2.0.0 archive was checksum-verified.
Full raw workflow artifacts, exact fixture digests and installer logs are
retained in the separate private benchmark repository; they are not publicly
accessible at present. These published summary results are maintainer-measured,
not independently reproduced.

These tests do not establish maximum throughput, performance on arbitrary
production images, complete ABI coverage, vulnerability-scanning accuracy,
or equivalence between static and runtime guarantees. Continue to use native
runtime smoke tests and appropriate image-policy and security tools alongside
Binwake.

</details>

## What's new in v2.0.0

- **Native startup validation:** ELF architecture, interpreters, loaders, optional
  shared-library graphs, GNU versions, relocation-symbol availability and
  explicitly declared CPU requirements.
- **Artifact policies:** check registry digests, offline OCI directories and
  archives; assert image files, permissions and configuration; enforce a
  whiteout-aware discarded-payload budget.
- **Deployment contracts:** inspect rendered Kubernetes launch context, signed
  digest-bound evidence and optional admission enforcement.
- **CI-native evidence:** JSON, JUnit, SARIF and optional CycloneDX 1.6 observed
  startup inventory, multi-platform policies, comparisons and verified caching.
- **Trust boundaries:** static checks never execute target code; separate trusted
  native and cross-platform Docker smoke checks are optional.

The original startup check and exit codes remain the defaults. Broader checks
are opt-in. Binwake complements native smoke tests, package SBOM tools and
vulnerability scanners; it does not replace them.

### Release validation

The [v2.0.0 release notes](docs/releases/v2.0.0.md) record passing applicable
CI and PR jobs and a corpus of 550 distinct immutable image references:
454 PASS, 8 FAIL (required platform missing), and 88 INCONCLUSIVE.
These are observed static outcomes, not measured runtime correctness or
proof of adoption.

## Try Binwake without changing your release pipeline

Save this as `.github/workflows/binwake-trial.yml` on your repository's default branch. Open **Actions → Try Binwake → Run workflow**. The default input is a known passing ARM64 control; the workflow only reads the image and does not deploy anything.

```yaml
name: Try Binwake
on:
  workflow_dispatch:
    inputs:
      image:
        description: Public or authorized image reference (prefer a digest)
        required: true
        type: string
        default: docker.io/calico/istio-ztunnel@sha256:067c56226281b6324e2ab8a1716bce3b1d04ee9949704244e6a2a55a53b3f862
      platform:
        description: Platform to inspect
        type: choice
        default: linux/arm64
        options:
          - linux/arm64
          - linux/amd64
          - all
permissions:
  contents: read
jobs:
  inspect:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - name: Check startup compatibility
        uses: Jothirmai/binwake@v2.0.0
        with:
          image: ${{ inputs.image }}
          platform: ${{ inputs.platform }}
```

For this known negative control, keep `linux/arm64` and change the image to `docker.io/calico/istio-ztunnel@sha256:5e5f9bef82e16e38833ddd37f92d14bcb232c7538e237cb87362380331294ea5`. The expected job failure is `ARCH_MISMATCH`; the corrected control is expected to pass. Both were checked with v1.0.1 against cached immutable OCI layouts. Remote pulls still depend on registry availability.

Then try an image your team is authorized to inspect. The action prints a JSON report to the job log. For private registries, configure your own registry sign-in first. The trial is opt-in, not a production gate: retain native runtime smoke tests, and explicitly check each required platform before making Binwake blocking.

Found a false positive, unexpected result, or useful integration? [Open an issue](https://github.com/Jothirmai/binwake/issues/new) with the version, requested platform, and a **redacted** report. Do not share credentials or private image details. Reporting usage is voluntary.

## Install

Download the matching Linux AMD64, ARM64, RISC-V 64, PPC64LE or s390x release archive, verify the published SHA-256 checksum, and extract `binwake` somewhere on your PATH.

Build locally with Go 1.25 or newer:

```sh
CGO_ENABLED=0 go build -trimpath -buildvcs=false -o binwake ./cmd/binwake
./binwake version
```

## Usage

```sh
# Check all supported native platforms in a remote image index.
binwake check registry.example.com/team/app:tag

# Prefer immutable digests when gating a release.
binwake check --platform linux/arm64 --format json \
  registry.example.com/team/app@sha256:YOUR_DIGEST

# Inspect an existing OCI image-layout directory, offline.
binwake check --layout ./image-layout

# Base images may not have a useful default startup command.
binwake check --command /bin/sh registry.example.com/team/base:tag
```

Put options **before** the image reference. Use `binwake check --help` for all options. The override is a single literal executable, never shell code.

Private registries use the standard Docker credential configuration, including credential helpers. Authenticate using your existing registry workflow (e.g. `docker login` or CI credential setup); Binwake does not need the daemon to be running. Credentials are not accepted on its command line. Inspect only images you're authorized to pull.

### Real verified example

```sh
binwake check \
  docker.io/calico/istio-ztunnel@sha256:5e5f9bef82e16e38833ddd37f92d14bcb232c7538e237cb87362380331294ea5
```

Expected result: exit 1, `ARCH_MISMATCH`, expected ARM64 but actual executable AMD64. This is a known Calico failure, not a newly discovered packaging defect. See [validation](docs/validation.md) for the corrected control and Bitnami example.

### GitHub Actions

Use the published action. Pin it to a reviewed commit SHA for strongest supply-chain hygiene.

```yaml
- name: Validate the pushed image
  uses: Jothirmai/binwake@v2.0.0
  with:
    image: registry.example.com/team/app@${{ steps.build.outputs.digest }}
    platform: all
```

Run this after building and pushing a candidate image, **before** promoting its digest to deployment. The composite action builds Binwake from its checked-in source, does not run the target image, writes a JSON report, and fails the CI step on exits 1 or 2. Inputs are passed as quoted environment variables, not injected into shell source.

The action also accepts optional `max-compressed`, `max-uncompressed`, `max-entries`, and `max-images` inputs with the same limits as the CLI. Keep defaults unless a larger image needs a higher budget. For example, `max-compressed: '734003200'` allows up to 700 MiB per inspected image.

The `all` platform setting inspects supported platforms that actually exist; it does not require both AMD64 and ARM64 to be present. For a release that must ship both architectures, set `require-platforms: linux/amd64,linux/arm64`.
 
The action exposes `report`, `junit`, `sarif`, `binary`, `exit-code`, and optional `cyclonedx` output. If desired, use your normal artifact-upload step with `if: always()` to retain that report. For private registries, authenticate before the action. Linux runners are the supported release environment.

## Dependency, ABI and startup policy

The original startup check remains the default. Opt into the broader static checks:

```sh
binwake check --dependencies --shell-delegation \
  --require-platforms linux/amd64,linux/arm64 --format json IMAGE
binwake check --dependencies --layout ./image-layout
```

In GitHub Actions, pin a reviewed release commit and set the inputs:

```yaml
- uses: Jothirmai/binwake@REVIEWED_COMMIT_SHA
  with:
    image: registry.example.com/team/app@sha256:YOUR_DIGEST
    dependencies: 'true'
    shell-delegation: 'true'
    require-platforms: linux/amd64,linux/arm64
```

### Dependency and ABI checks

Binwake reads ELF64 `PT_DYNAMIC` records and file-backed string/version tables
without section headers, recursively resolves supported `DT_NEEDED` names
against the merged OCI filesystem, and checks GNU version requirements against
the identified provider's version definitions. Shared libraries may have zero
entry points and need not have execute bits. The report includes the requesting
object, needed name, resolved path, architecture, layer, checksum and process
root; reused dependencies and cycles retain their graph edges.

Supported search behavior includes explicit paths, image `LD_LIBRARY_PATH`,
glibc RPATH inheritance and per-object RUNPATH, modern/compatibility glibc
1.1 cache tables, known standard glibc default-directory profiles recognized
from the loader's read-only data, and musl default/custom path files with
inherited RPATH/RUNPATH. The default-directory profile is a bounded recognition
of standard loader data, not proof that arbitrary loader code implements those
semantics. Native machine class, ELF byte order, OS/ABI identification and
reserved native machine flags are checked within this scope.

Examples of confirmed failures are missing explicit library paths, a wrong
architecture explicit shared object and absent non-weak GNU version definitions
on a versioned provider. Deep checks additionally handle RISC-V, PPC64LE ELFv2 and big-endian s390x within their modeled ABI scope. Supported modern x86-64 glibc hardware-capability selection requires an explicitly declared target CPU level; legacy kernel-dependent cache entries require a declared deployment `--target-kernel` (never inferred from the CI runner); the recognized glibc 2.36+ loader profile no longer uses cache OS-version filtering. Unsupported cache formats, legacy hardware-capability selection, ambiguous symlink origins, custom loader
layouts, unversioned providers, unsupported dynamic tokens, secure execution
and unsupported preload/audit configuration are INCONCLUSIVE where they prevent a reliable check. Literal absolute glibc `LD_PRELOAD` paths are checked as additional dependency roots (up to 16), including their transitive dependencies; runtime symbol interposition and preload under the ABI-binding profile remain outside scope.
No claim is made about exact runtime symbol binding, arbitrary `dlopen`,
CPU-specific instruction execution, or runtime environment overrides.

### Shell delegation and platform policy

With `--shell-delegation`, a recognized shell shebang, literal `sh -c`
startup command, or explicit shell script operand (such as `bash /app/run.sh`)
can delegate to a fixed executable. The bounded grammar accepts one unconditional
`exec` or path-qualified external command, an argument-free literal shell,
optional `set -e` / `set -eu`, whole-line comments, simple literal arguments and
optional final `"$@"` forwarding when the command target is fixed.
Explicit script operands are checked for existence and read permissions instead
of execute permissions. They must have recognized shell metadata or a `.sh`
suffix. It never expands variables, executes statements, follows shell
conditionals or evaluates arbitrary scripts. Unsupported shell bodies remain
INCONCLUSIVE; with dependency checks enabled, the already-established native
chain is still checked and reported separately. Use an absolute `--command`
for a separate validation of a known workload executable, not as evidence that
a dynamic wrapper will actually execute it.

With the separate opt-in `--shell-analysis` flag, Binwake parses a bounded
POSIX/Bash AST and tracks known image or deployment arguments, quoted variables,
simple assignments, exports, literal string conditions, bounded loops and
explicit absolute sourced shell files to a deterministic `exec`. It does not
run the script. Unmodeled commands, dynamic values, substitutions, filesystem
side effects and unsupported shell semantics remain INCONCLUSIVE.

Capture an actual target Linux host's kernel and architecture with
`binwake target-profile > target.json`. Pass that file to
`check --dependencies --target-profile target.json` or `workload` to bind the
static policy to the observed platform and kernel; this is not an assertion
about an unsampled deployment host. For dynamic startup wrappers, restricted
`runtime --profile` and deployment-bound `observe` produce separate runtime
observations without changing static verdicts. See the
[deployment verification guide](docs/production-readiness.md).

With `--require-platforms`, an explicitly required selected native platform
must be inspected. A confirmed absent platform fails with
`REQUIRED_PLATFORM_MISSING`; incomplete index inspection is inconclusive.
The existing JSON schema is additive: `checks`, `required_platforms`,
`required_by`, `needed`, and `process` describe enabled checks and graph edges.

### Resource bounds and evidence

Per ELF, the normal retained prefix is bounded to 16 MiB and adaptively extends up to 128 MiB only when metadata is outside the retained prefix. Dynamic entries are bounded to 4,096,
needed names to 256, GNU version auxiliary records to 2,048, and string contents
to 64 KiB. Glibc cache input is capped at 8 MiB and 65,536 entries; decoded cache
metadata is capped at 16 MiB. Each image has a 64 MiB metadata budget, and each
startup graph is bounded to 4,096 dependency edges and 8,192 version requirements.
Shell bodies are limited to the 64 KiB header prefix. Original image byte,
entry, time, and metadata-work limits remain in force. No target code runs.

See [v2 validation evidence](docs/v2-validation.md) and [development scope](docs/v2-roadmap.md).
Keep native smoke tests and security scans: successful static checks are not a
guarantee that a container starts or behaves correctly.

## Result contract

| Status | Exit | Meaning |
|---|---:|---|
| PASS | 0 | Every selected, supported, inspected startup chain passed the implemented static checks. |
| FAIL | 1 | At least one confirmed violation of the native startup contract was found. |
| INCONCLUSIVE | 2 | Inspection was incomplete, unsupported or could not reliably resolve startup; also used for usage errors. |
| SKIPPED | — | An explicitly identified non-runtime artifact or out-of-scope platform/variant. Does not establish compatibility. |

An index with only skipped results, missing/unknown platform metadata, or an empty index is INCONCLUSIVE (unless a confirmed failure takes precedence). An omitted optional descriptor platform is resolved from the image config. A failure has exit-code priority over incomplete results, but both remain in the per-platform report.

JSON schema version 1 includes root / child manifest digests, platform, startup path, per-chain executable format and architecture, originating layer digest, SHA-256 of executable candidates, findings, and inspected byte counts. It is machine-readable even when validation fails.

## Scope and limitations

- The default `all` selection covers Linux AMD64 and ARM64; RISC-V 64, PPC64LE and s390x are explicitly selectable within their modeled ABI scope. Unsupported CPU variants are reported as skipped. A 32-bit compatibility executable is inconclusive; this depends on the actual host kernel. Custom binfmt handlers/emulation are not modeled.
- Inspects ENTRYPOINT, or CMD when ENTRYPOINT is empty. Handles absolute paths, image WorkingDir-relative paths and bare commands with an explicit image PATH. If bare PATH is absent, report INCONCLUSIVE rather than guessing runtime injection.
- Supports standard ELF architecture / bounded program-header inspection, PT_INTERP loaders, script shebangs and simple `/usr/bin/env program` indirection. Complex env options / unusual header layouts are inconclusive.
- Virtual OCI filesystem applies ordinary and opaque whiteouts, directories, relative / absolute symbolic links and hardlinks. It never extracts image-layer files to the host. OCI archive staging copies only bounded layout metadata and content-addressed blobs to a private temporary directory. Layer media types: gzip, zstd and uncompressed tar. Unrecognized or non-distributable media and external descriptor URLs are incomplete.
- Checks image/manifest/layer SHA-256 and layer DiffID against the bytes received; verification of publisher identity or signed evidence is a separate opt-in operation.
- Resource limits default to 512 MiB compressed, 2 GiB uncompressed and 250,000 tar entries per platform; 32 runnable image descriptors, bounded metadata work, and a three-minute timeout. Limits are configurable via CLI. Large or unsupported cases fail closed rather than silently passing.
- **Not a runtime-health, security, or comprehensive shared-library scanner.** It does not execute shell bodies, discover arbitrary subsequent processes, resolve DT_NEEDED libraries in the default mode (enable dependency checks), model arbitrary capabilities, mounts, entrypoint overrides you did not supply, or guarantee that the program starts successfully. Continue running native smoke tests and security scans.
- Use with public or authorized private registries. It follows standard registry redirects for artifact retrieval; static checks never push, delete or modify registry artifacts; explicit evidence publication is a separate operation. Run on a system with appropriate registry access.

## Development and release

```sh
go mod verify
go vet ./...
go test -race -count=1 -cover ./...
go test ./internal/binwake -run '^$' -fuzz FuzzInspectHeader -fuzztime 5s -parallel 2
bash scripts/build-release.sh v2.0.0
```

CI tests on native Linux AMD64 and ARM64 runners, including packaged executable smoke tests, and exercises the composite Action against a loopback fixture registry. After all gates pass on main, CI publishes a new VERSION (only if it does not already have a release), with Linux AMD64, ARM64, RISC-V 64, PPC64LE and s390x archives, SHA-256 checksums and third-party notices using Go 1.27.5. Builds with the same toolchain and source produce reproducible archives. The local test suite includes a read-only loopback registry with Basic authentication, virtual filesystem edge cases, supported compression, integrity failures and native startup-chain checks. The optional real-image verification script uses only public immutable image reads.

License: Apache-2.0.

### Production-readiness extension

See [production-readiness](docs/production-readiness.md) for canonical deployment-bound admission, signed evidence lifecycle, OCI referrers, optional native runtime evidence, persistent verified cache, additional architecture headers, policy/batch commands, verified release installation and corpus tooling.

New optional image assertions, OCI archive input, layer-payload gate, CycloneDX startup inventory, and cross-platform runtime evidence: see [competitive coverage](docs/competitive-validation.md).
