# Binwake

**Catch native container startup incompatibilities before deployment.**

Binwake is a read-only CI check for published container images. It compares each selected Linux AMD64/ARM64 manifest and image configuration against the actual configured startup executable and its recognized interpreter / ELF loader chain. It does not execute image code or require a Docker daemon.

Unlike image format validation or a file-existence assertion, Binwake can distinguish an executable built for the wrong CPU from a compatible one. It is complementary to vulnerability scanners, Tare dependency checks, and native container smoke tests.

[GitHub Marketplace](https://github.com/marketplace/actions/binwake) · [v1.0.1 downloads](https://github.com/Jothirmai/binwake/releases/tag/v1.0.1) · [Validation evidence](docs/validation.md)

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
        uses: Jothirmai/binwake@1ad5f317eb7a62f32be21cd5a1ffe956df145e22 # v1.0.1
        with:
          image: ${{ inputs.image }}
          platform: ${{ inputs.platform }}
```

For this known negative control, keep `linux/arm64` and change the image to `docker.io/calico/istio-ztunnel@sha256:5e5f9bef82e16e38833ddd37f92d14bcb232c7538e237cb87362380331294ea5`. The expected job failure is `ARCH_MISMATCH`; the corrected control is expected to pass. Both were checked with v1.0.1 against cached immutable OCI layouts. Remote pulls still depend on registry availability.

Then try an image your team is authorized to inspect. The action prints a JSON report to the job log. For private registries, configure your own registry sign-in first. The trial is opt-in, not a production gate: retain native runtime smoke tests, and explicitly check each required platform before making Binwake blocking.

Found a false positive, unexpected result, or useful integration? [Open an issue](https://github.com/Jothirmai/binwake/issues/new) with the version, requested platform, and a **redacted** report. Do not share credentials or private image details. Reporting usage is voluntary.

## Install

Download the Linux AMD64 or ARM64 release archive, verify the published SHA-256 checksum, and extract `binwake` somewhere on your PATH.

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

After the first release has passed CI, use the published action. Pin it to a reviewed commit SHA for strongest supply-chain hygiene.

```yaml
- name: Validate the pushed image
  uses: Jothirmai/binwake@v1.0.1
  with:
    image: registry.example.com/team/app@${{ steps.build.outputs.digest }}
    platform: all
```

Run this after building and pushing a candidate image, **before** promoting its digest to deployment. The composite action builds Binwake from its checked-in source, does not run the target image, writes a JSON report, and fails the CI step on exits 1 or 2. Inputs are passed as quoted environment variables, not injected into shell source.

The action also accepts optional `max-compressed`, `max-uncompressed`, `max-entries`, and `max-images` inputs with the same limits as the CLI. Keep defaults unless a larger image needs a higher budget. For example, `max-compressed: '734003200'` allows up to 700 MiB per inspected image.

The `all` platform setting inspects supported platforms that actually exist; it does not require both AMD64 and ARM64 to be present. For a release that must ship both architectures, run two explicit checks, one with `platform: linux/amd64` and another with `platform: linux/arm64`.
 
The action exposes `report` (the JSON file path) and `exit-code`. If desired, use your normal artifact-upload step with `if: always()` to retain that report. For private registries, authenticate before the action. Linux runners are the supported v1 release environment.

## Experimental dependency validation (v2 development)

On this development branch, opt in to ELF shared-library dependency validation:

```sh
binwake check --dependencies --platform linux/arm64 --format json IMAGE
binwake check --dependencies --layout ./image-layout
```

From a workflow using this branch's reviewed commit, set the Action input
`dependencies: 'true'`. Existing v1 invocations retain their original behavior.
This is a development feature, not part of the published v1.0.1 release.

The scanner reads ELF64 `PT_DYNAMIC` and its file-backed string table directly,
including stripped objects, and follows supported `DT_NEEDED` paths recursively
in the final OCI filesystem. It records each resolved object's architecture,
digest, originating layer, `required_by` path and `needed` name in the existing
JSON chain. Shared objects need not have an executable entry point or execute bits.
Missing explicit library paths and incompatible explicitly named ELF objects
are confirmed failures. Fully inspected dependency graphs report
`STARTUP_DEPENDENCIES_MATCH`.

The experimental resolver assumes standard native glibc or musl loader names.
It models explicit paths, image-configured `LD_LIBRARY_PATH`, glibc
`DT_RUNPATH` with bounded `$ORIGIN` expansion, and default musl search directories.
It is deliberately conservative: glibc cache and distro-specific default paths,
inherited RPATH, custom musl search configuration, hardware-capability directories,
preloading/auditing and unsupported metadata can produce INCONCLUSIVE.
It does not verify symbol/ABI versions, arbitrary runtime `dlopen`, effective
credentials, runtime environment overrides or shell bodies. Keep native smoke tests.

Per-file ELF prefix inspection is bounded to 16 MiB; each dynamic table is
limited to 4,096 entries, each object to 256 needed names and 64 KiB of
retained string contents, each image to a 64 MiB metadata budget and each
startup graph to 4,096 edges. Image byte/entry/timeout limits still apply.
No container code runs, and no image file is extracted to the host.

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

- Native Linux AMD64 (baseline) and ARM64 (baseline / v8) only; unsupported CPU variants are reported as skipped. A 32-bit compatibility executable is inconclusive; this depends on the actual host kernel. Custom binfmt handlers/emulation are not modeled.
- Inspects ENTRYPOINT, or CMD when ENTRYPOINT is empty. Handles absolute paths, image WorkingDir-relative paths and bare commands with an explicit image PATH. If bare PATH is absent, report INCONCLUSIVE rather than guessing runtime injection.
- Supports standard ELF architecture / bounded program-header inspection, PT_INTERP loaders, script shebangs and simple `/usr/bin/env program` indirection. Complex env options / unusual header layouts are inconclusive.
- Virtual OCI filesystem applies ordinary and opaque whiteouts, directories, relative / absolute symbolic links and hardlinks. It never extracts files to the host. Layer media types: gzip, zstd and uncompressed tar. Unrecognized or non-distributable media and external descriptor URLs are incomplete.
- Checks image/manifest/layer SHA-256 and layer DiffID against the bytes received; no trust claim about the publisher or cryptographic signature.
- Resource limits default to 512 MiB compressed, 2 GiB uncompressed and 250,000 tar entries per platform; 32 runnable image descriptors, bounded metadata work, and a three-minute timeout. Limits are configurable via CLI. Large or unsupported cases fail closed rather than silently passing.
- **Not a runtime-health, security, or comprehensive shared-library scanner.** It does not execute shell bodies, discover arbitrary subsequent processes, resolve DT_NEEDED libraries in the default v1 mode (see experimental mode above), evaluate effective UID/GID, capabilities, mounts, entrypoint overrides you did not supply, or guarantee that the program starts successfully. Continue running native smoke tests and security scans.
- Use with public or authorized private registries. It follows standard registry redirects for artifact retrieval; it never pushes, deletes or modifies registry artifacts. Run on a system with appropriate registry access.

## Development and release

```sh
go mod verify
go vet ./...
go test -race -count=1 -cover ./...
go test ./internal/binwake -run '^$' -fuzz FuzzInspectHeader -fuzztime 5s -parallel 2
bash scripts/build-release.sh v1.0.0
```

CI tests on native Linux AMD64 and ARM64 runners, including packaged executable smoke tests, and exercises the composite Action against a loopback fixture registry. After all gates pass on main, CI publishes a new VERSION (only if it does not already have a release), with Linux AMD64 and ARM64 archives, SHA-256 checksums and third-party notices using Go 1.27.5. Builds with the same toolchain and source produce reproducible archives. The local test suite includes a read-only loopback registry with Basic authentication, virtual filesystem edge cases, supported compression, integrity failures and native startup-chain checks. The optional real-image verification script uses only public immutable image reads.

License: Apache-2.0.
