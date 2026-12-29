# Competitive coverage and release verification

Binwake is an immutable-artifact startup compatibility gate, not a general
container management, package vulnerability, or application test framework.
The following optional checks extend the same digest-bound, fail-closed
contract without changing default inspection policy or exit codes.

| Adjacent tool | Overlap | Binwake boundary |
|---|---|---|
| [container-structure-test](https://github.com/GoogleContainerTools/container-structure-test) | Final image file and metadata assertions, trusted runtime smoke checks | No general regex file-content or stdout assertions; no arbitrary commands executed by the static scanner. |
| [crane](https://github.com/google/go-containerregistry/tree/main/cmd/crane) | Registry and OCI layout access, local OCI archive inspection | No image mutation, copy, or general registry management. |
| [Dive](https://github.com/wagoodman/dive) | Layer payload accounting and CI waste threshold | Reports logical regular-file payloads, not compressed-size savings or a layer browsing UI. |
| [Syft](https://github.com/anchore/syft) | CycloneDX observed startup-object inventory | Explicitly incomplete; no package ecosystem catalog or CVE claims. |
| [Docker/QEMU](https://docs.docker.com/build/building/multi-platform/) | Restricted trusted native or explicitly cross-platform process checks | Static scanning never emulates or executes the image; cross-platform runtime evidence never satisfies a native-runtime check. |

## Declarative final image assertions

Add an optional `assertions` array to the existing semantic scan policy.
Each rule uses `kind`, an optional `target`, and an optional exact string
`value`. At most 128 rules are allowed, and the selected policy content
is included in the policy hash. The same rules are applied to every selected
platform. A mismatch is a definite failure; unknowable observations are
inconclusive. Assertions complement startup checks, never replace them.

```json
{
  "platform": "all",
  "require_platforms": "linux/amd64,linux/arm64",
  "assertions": [
    {"kind": "path-type", "target": "/app/server", "value": "file"},
    {"kind": "path-mode", "target": "/app/server", "value": "0755"},
    {"kind": "path-absent", "target": "/root/.ssh"},
    {"kind": "env-equals", "target": "APP_ENV", "value": "production"},
    {"kind": "port-present", "target": "8080/tcp"},
    {"kind": "entrypoint", "value": "[\"/app/server\"]"}
  ],
  "max_discarded_payload_bytes": 10485760
}
```

Supported rules:

- Paths: `path-exists`, `path-absent`, `path-type` (file, directory,
  symlink, char, block, fifo), `path-mode` (four octal digits),
  `path-uid`, `path-gid`, `path-link` (exact symlink text).
  The final component is not followed. Parent symlinks are resolved inside
  the image. Implicit directory owner/mode metadata is inconclusive.
- File contents: `file-sha256` follows the final symlink and checks the
  exact digest of regular-file payload, including non-executable files.
  Hashing is streamed, with the existing layer limits; no contents exported.
- Config: `env-present`, `env-absent`, `env-equals`, `label-present`,
  `label-absent`, `label-equals`, `port-present`, `port-absent`;
  `working-dir`, `user`, `entrypoint`, `cmd` use no target. Entrypoint
  and CMD values are JSON-encoded string arrays. These check raw image
  config, not inferred runtime defaults or deployment overrides.

Presence/absence rules take no value. Duplicate conflicting environment
values are inconclusive. Rule indices and kinds appear in evidence; expected
or actual config values do not. **Do not place secrets in semantic policies**:
policy hashes are public commitments, not password protection. All image
assertions and layer accounting operate before the deployment overlay.

## OCI archive gate before registry push

```sh
docker buildx build --platform linux/amd64,linux/arm64 \
  --output type=oci,dest=image.tar .
binwake check --policy-file policy.json --oci-archive image.tar --format json
```

The outer archive must be an uncompressed OCI image-layout tar. The
default total cap is 4 GiB; `--max-archive-bytes` permits at most 64 GiB.
Only standard layout metadata and canonical SHA-256 blob names are written
to a private temporary directory, which is cleaned up on exit. Symlinks,
hardlinks, sparse entries, duplicates, traversal and unexpected members
are rejected; image layers themselves are never extracted to disk. Keep
existing per-image limits appropriate for the artifact. Root identity is the
OCI layout index digest, which is not necessarily the registry root digest
after publishing. Recheck the destination digest before deployment.
Docker-save tar archives are not OCI layout archives.

The Action accepts either `image` or `oci-archive`, never both:

```yaml
- uses: Jothirmai/binwake@FULL_REVIEWED_COMMIT_SHA
  with:
    oci-archive: image.tar
    policy-file: policy.json
    cyclonedx: 'true'
```

## Layer accounting and inventory

Set `max_discarded_payload_bytes` to an integer (zero enforces no discarded
regular payload) to activate accounting and policy enforcement. A report
contains total logical regular-file payload bytes, bytes retained by the
final filesystem, discarded bytes, and per-layer values. Whiteouts,
opaque directories, replacement and surviving hardlinks are modeled.
A repeated layer is a separate payload occurrence. Tar metadata, sparse
physical storage, deduplication between layers, and compression savings are
not measured; these are not Dive's efficiency estimates.

```sh
binwake render --report report.json --format cyclonedx > startup.cdx.json
```

The [CycloneDX](https://cyclonedx.org/) 1.6 inventory contains observed
digest-backed startup objects and source-layer/manifest/platform evidence.
It deliberately declares incomplete composition, including on PASS. Use Syft
for a full package inventory and a dedicated vulnerability scanner for
vulnerability findings. A partially verified or redacted report may contain
fewer or no objects. The command is report rendering, not a new verification.

## Trusted cross-platform runtime

If a trusted Docker daemon has already been configured for cross-platform
execution, `binwake runtime --trusted-image --allow-cross-platform ...`
permits a digest-pinned, image-only, single-platform passing static report
to be tested there. No emulator is installed or enabled by Binwake.
Cross-platform execution yields a distinct check and policy hash; the
native-only admission requirement remains unchanged. Runtime checks reject
static evidence produced with a literal command override because the
container starts its default process. Restricted container protections,
cleanup, and fail-closed infrastructure handling remain in effect.
