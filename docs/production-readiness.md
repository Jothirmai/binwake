# Production-readiness extension

The static scanner remains daemonless. Native runtime verification is a separate,
explicit opt-in operation for **trusted, locally pulled** images. No static
result guarantees arbitrary instructions, dynamic loading or application
initialization. The foundation was released in v2.0.0; v2.1.0 adds the context-bound runtime evidence and bounded startup analysis described below. Additional checks remain opt-in.

## Exact deployment admission

`binwake workload --deployment rendered.yaml` emits independent reports for
every named regular, init and ephemeral container across rendered workloads.
`check --deployment` selects one. Reports bind to the canonical complete
PodSpec plus selected role and name, not raw YAML bytes or status/metadata.
Use the actual API-defaulted Pod (server-side dry-run before enforcement)
when preparing evidence. A mutation to command, arguments, image, environment,
mounts, identity, sidecars or other spec fields changes the contract.
Literal environment substitutions from earlier explicit env entries and
`$$` escaping are modeled. Immutable Secret/ConfigMap references and full-volume projected mounts are supported with an independently bound snapshot. Arbitrary/mutable volumes, service-derived variables, direct node assignment, custom schedulers and unmodeled runtime policies remain inconclusive. Do not copy secret values into
reports. Disable service-account token mounts when they are not needed for the
verified fixture. A changed/defaulted spec requires fresh evidence; the gate
does not silently accept a different deployment.

Strict admission is the default. Legacy image-only admission requires
`"mode":"image"`. Deployment mode keys local envelopes by `contract_hash`;
verify each container's selected platform, protected policy hash, and
`deployment-context,pod-spec-contract,launch-permissions` checks.
For mixed architecture deployments configure `platform_policies` mapping
platform to its expected semantic policy hash. A platform selector is required.
Direct node assignment on CREATE and custom scheduling remain unsupported. Scheduled metadata-only UPDATE is permitted when the complete old/new PodSpec and identity are unchanged. Changed scheduled specs require the optional trusted node API lookup and fresh contract evidence.

## Evidence lifecycle

`binwake attest --lifetime 24h` signs issue and expiry timestamps. The
verification policy can require a max age, exact scanner versions and a
trusted set of platforms/checks. `verify --max-age 24h --versions VERSION`
enforces both. Untimed legacy envelopes are not accepted by freshness-enforcing
policies. The operator-protected admission policy can contain:

- `trusted_keys`: map from SHA-256 fingerprint of raw Ed25519 public key bytes
  (prefixed `sha256:`) to base64 raw public key bytes. The optional `--key`
  PEM is an additional trusted key.
- `revoked_keys`: key fingerprints; `revoked_evidence`: SHA-256 of exact
  signed envelope payload bytes. Expired/revoked local entries deny their own contracts but no longer disable independent valid contracts; remove them during normal rotation. Keep private keys out of policy and reports.
- `max_age_seconds` (deployment default 86400), `allowed_versions` and
  `registry_repositories` (exact canonical allowlisted registry repository
  names). Unknown or mismatched evidence denies.
- `attestations`: optional locally provisioned envelopes; registry sources
  can be used instead. The webhook reloads policy and public key files every
  five seconds on access; invalid reloads make it unavailable (fail closed).

```sh
binwake publish --image "$IMAGE_AT_DIGEST" --attestation envelope.json --key public.pem
binwake discover --image "$IMAGE_AT_DIGEST" > candidates.json
```

Publications are immutable OCI referrer artifacts under the same repository,
not changes to the subject image. Discovery verifies artifact manifest and
blob digests and returns **untrusted** candidates. Admission/verify must check
the signature and expected policy, context, platform and freshness. The OCI
referrers API and tag fallback are handled by the registry client; a local
registry round-trip is tested. Registry credentials and repository allowlists
must be operator-controlled.

For keyless signing, use an independently verified, supported Cosign
installation and a trusted OIDC signing identity. `predicate` exports a
timestamped in-toto predicate; sign it using your existing OIDC workflow.
Use the exact identity/issuer flags, not a broad identity regexp:

```sh
binwake predicate --report report.json > predicate.json
cosign attest --yes --type https://github.com/Jothirmai/binwake/startup-contract/v1 --predicate predicate.json "$IMAGE_AT_DIGEST"
binwake verify-cosign --image "$IMAGE_AT_DIGEST" --identity "$EXPECTED_IDENTITY" --issuer "$EXPECTED_ISSUER" --policy-hash "$EXPECTED_POLICY_HASH" --platforms linux/amd64 --checks startup,dependencies --max-age 24h
```

The verifier delegates signature/certificate/transparency verification to the
operator-installed Cosign, then enforces the statement policy itself.
The webhook also supports exact keyless identity/issuer with an approved registry repository, using an explicit trusted Cosign path. It revalidates the verified statement against the current policy, freshness and payload revocation list; a bounded 30-second positive cache reduces repeated verification. The GitHub OIDC integration job performs real signing and verification against a disposable local registry.

## Optional native runtime evidence

```sh
# Explicitly pull the trusted digest on a matching native runner first.
docker pull --platform linux/amd64 "$IMAGE_AT_DIGEST"
binwake check --abi --platform linux/amd64 --require-platforms linux/amd64 --format json "$IMAGE_AT_DIGEST" > static.json
binwake runtime --trusted-image --image "$IMAGE_AT_DIGEST" --platform linux/amd64 --report static.json --mode exit --expect-exit 0 --timeout 30s > runtime.json
```

The Docker daemon must match the selected platform. The test requires matching
single-platform, versioned, passing image-only static evidence and an immutable
local image digest. No automatic pull, host mount, privileged execution or
application log capture. The isolated container has no network, a read-only
root filesystem, no image-declared or unexpected writable volume mounts, dropped capabilities, no-new-privileges and bounded process,
memory and CPU resources. Run on a disposable dedicated runner; containers are
not a perfect isolation boundary. Exit mode tests the default image process;
health mode tests its declared Docker health check. Cleanup removes anonymous volumes. A timeout, environment
failure or OOM is inconclusive, not a successful boot. The optional augmented
passing report has a separate runtime-policy hash and check name; it is not
evidence of full Kubernetes runtime behavior or every application code path.

## Resolving inconclusive startup evidence

Use these optional stages in order. They expand the available evidence, not
the definition of a passing static report.

1. `check --dependencies --shell-analysis` enables bounded POSIX/Bash AST
   analysis in addition to literal delegation. Known argv and explicitly
   declared environment values may select a branch. It supports quoted
   parameters, literal string predicates, assignments, export, bounded
   for-loops and absolute in-image shell sources. It stops at a deterministic
   external exec. No shell is executed; external prelude commands, dynamic
   expansions, pipelines, redirections, missing environment, and unsupported
   semantics remain inconclusive. Source is limited to 64 KiB, 1,024 lines,
   1,024 evaluation steps, 32 loop iterations and eight source levels.
2. On the actual intended native Linux host, run
   `binwake target-profile > target.json`. Use it with `--dependencies
   --target-profile target.json` to bind the kernel version, platform and
   profile digest into the report/policy. Do not substitute CI measurements for
   production nodes. This is an operator-supplied observation, not a signed
   host identity or a CPU feature inventory. Repeat for each materially
   different target.
3. For a dynamic image wrapper, first retain an independent passing default
   image startup report (`core.json`) and the matching extended report
   (`deep.json`, which may be INCONCLUSIVE but not FAIL). Explicitly pull the
   trusted digest on the matching native disposable runner. Example:

   ```sh
   printf '%s\n' '{"schema_version":1,"args":["--version"]}' > profile.json
   binwake runtime --trusted-image --image "$IMAGE_AT_DIGEST" \
     --platform linux/amd64 --report core.json --unresolved-report deep.json \
     --profile profile.json --mode exit --expect-exit 0 --timeout 30s
   ```

   Profile args replace CMD, not Entrypoint. The daemon's platform, image
   digest, entrypoint and observed kernel must match the supplied evidence.
   Omit args to test the unchanged default process. Optional environment
   names (not values) can be declared in `environment`; values must already
   exist in the invoking environment and require `--profile-key` pointing
   to an operator-protected 32-byte file. They are HMAC-bound without values
   in the report or command arguments. Loader/shell injection variables and
   PATH overrides are rejected. The original isolation rules stay in effect.
   A version command proves only that path executed, not default boot.
4. For a workload requiring network, credentials, hardware or volumes,
   use an authorized staging deployment instead of weakening isolation.
   Scan its API-defaulted PodSpec with `check --deployment pod.json
   --container app --dependencies --shell-analysis`, then retrieve actual
   Pod and matching Node JSON from the staged cluster:

   ```sh
   kubectl get pod "$POD" -o json > observed-pod.json
   kubectl get node "$NODE" -o json > observed-node.json
   binwake observe --pod observed-pod.json --node observed-node.json \
     --report deep.json --container app --mode ready
   ```

   Use `--mode exit --expect-exit 0` for an intentional terminating job.
   Pod/Node snapshots must establish the exact static contract, native
   platform, compatible kernel, actual repository-qualified child manifest
   digest, container ID, no restarts and the selected observed state.
   Scheduler-added nodeName is excluded from the contract comparison;
   all other PodSpec mutations require fresh evidence. When the static report
   binds immutable external resources, use fresh Kubernetes object JSON
   with `--context-file` and the same protected 32-byte `--context-key`.
   The namespace, object UID, contents and original HMAC binding must match.
   Do not export Secret snapshots, HMAC keys, or full runtime inspection
   containing environment values to logs or CI artifacts. Scratch
   `emptyDir` mounts are allowed with the immutable resource binding, but
   their contents are not modeled: the static result remains INCONCLUSIVE.
   Bound mounted resources additionally require actual runtime mount metadata:
   the declared destination and read-only mode must match exactly. This checks
   the mounting contract, not the bytes currently stored in a writable volume.

   For runtimes whose Pod imageID names the multi-architecture index rather
   than the actual child, collect a bounded content-addressed manifest graph:

   ```sh
   binwake manifest-proof --image "$IMAGE_AT_DIGEST" > manifests.json
   # On the authorized node, fetch the exact Pod container ID (not an image tag).
   # Preserve just status identity/labels/state/timestamps; never capture env.
   crictl inspect "$CONTAINER_ID" | jq '{status:(.status|{id,image,imageRef,imageId,labels,state,startedAt,finishedAt,exitCode,mounts:(.mounts|map({containerPath,readonly}))})}' > runtime.json
   binwake observe --pod observed-pod.json --node observed-node.json \
     --report deep.json --container app --mode exit --expect-exit 0 \
     --runtime-kind containerd --runtime-file runtime.json --manifest-proof manifests.json
   ```

   The scanner records the verified image config digest. Observation verifies
   the exact running-container ID, Pod UID, name and namespace, native runtime
   identity, state and timestamps; the manifest graph must prove that this
   config identifies **one** child of the verified root. Missing siblings,
   duplicate config identities, inconsistent image refs and altered snapshots
   fail closed. A bare config digest without independent root/child manifest
   provenance is still inconclusive. CRI-O uses the same CRI shape
   (`--runtime-kind cri-o`); Docker uses a single-container inspect JSON array
   (`--runtime-kind docker`) containing only ID, image, Config.Image,
   Kubernetes identity labels, State, and Mounts (Destination and RW). Do not save full Docker or CRI
   inspection output containing secrets. Runtime-specific versions that
   omit the required identity remain inconclusive. The snapshots are trusted
   operator inputs, not signed runtime attestations. Observation does not
   authenticate the API, schedule a Pod or authorize admission.

Profile and deployment observations are separate JSON evidence. A successful
observation does not upgrade INCONCLUSIVE to static PASS, override a confirmed
static FAIL, or authorize admission. No production-wide reliability claim
follows from a sampled test. Report static status, tested profile, observed
runtime status and remaining unknowns separately.

## ABI and CPU

`--strict-binding` additionally checks candidate symbol types and COPY storage
sizes conservatively, returning inconclusive for ambiguity. `--discover-plugins`
with `--plugin-loader` checks recognized Python site/dist-packages, Node
`.node` and JVM/JNI shared objects in the layered filesystem. Explicit
`--scope` and `--plugins` remain available. Arbitrary dynamic loading and
process-specific interposition still need native runtime evidence.

ABI mode reads bounded inline Go build settings (GOAMD64 and GOARM64) as
declared compiler requirements. Use `--amd64-level 1..4` and
`--arm64-target v8.0[,lse][,crypto]` (supported ranges v8.0-v8.9/v9.0-v9.5).
The declared x86 GNU property check remains in force. No metadata declaration
is an exhaustive instruction-stream analysis. Cross-compiled native Go
controls exercise known incompatible and compatible CPU profiles.

Explicit `--platform linux/riscv64`, `linux/ppc64le`, and `linux/s390x` support
ELF header/startup chain architecture checks. Deep dependency/ABI mode for
these extra platforms returns INCONCLUSIVE; native test runners for those
architectures are not yet included. `all` retains its established AMD64/ARM64
meaning to avoid unexpectedly scanning extra platforms.

## Scale, usability and distribution

`--cache-dir DIR --cache-bytes N` caches only complete verified compressed
layer bytes under a private directory. Each cross-process hit is fully
reparsed and revalidated against compressed digest/size and DiffID, so
tampering fails closed. Capacity is bounded and saturation skips writes.
No cached parser metadata is trusted. Cache paths can contain proprietary
image bytes: do not share a cache with untrusted users or unrelated projects.
Use the in-process cache for metadata reuse and `--parallel` for platform
parallelism.

`binwake batch --refs refs.txt --policy-file policy.json --jobs 4` accepts
1-1000 distinct digest-pinned references and streams ordered JSON reports in
bounded groups. A JSON policy file supports scanner settings; explicit CLI
flags override it and the resulting semantic hash reflects the effective
configuration. For example:

```json
{"platform":"linux/amd64","require_platforms":"linux/amd64","abi":true,"amd64_level":2,"strict_binding":true,"permissions":true}
```

Known findings carry remediation guidance without inventing source lines.
The Action can use a reviewed precompiled release by supplying both
`release-version` and an independently trusted `release-sha256` archive
checksum. It verifies the hash before extracting the executable and checks
the version. Omit both to retain the source-build workflow. The release
builder creates Linux archives for AMD64, ARM64, RISC-V 64, PPC64LE and S390X;
the latter three are cross-built, not native runtime-tested.

## Installation and integration tests

The Helm chart in `deploy/helm/binwake` installs the webhook Deployment,
Service, opt-in namespace selector and fail-closed webhook. Provide a
reviewed digest-pinned admission image built with
`deploy/Dockerfile.admission` (verified binary plus trusted CA bundle),
operator-created policy ConfigMap, TLS Secret, public-key Secret if used, and
the matching base64 CA. The webhook uses non-root read-only containers and
health endpoints. Label only trial namespaces after the API admission test.
Use separate protected signing infrastructure and do not allow untrusted
users to edit policy or evidence. The chart does not install certificates,
private keys, registry credentials or grant cluster API permissions.

`scripts/smoke-cluster.sh` creates a disposable kind cluster in its own
kubeconfig, installs the Helm chart and tests actual API dry-run acceptance
and rejection of a mutated Pod. `scripts/smoke-runtime.sh` builds and pushes
only a locally generated trusted test executable to a loopback fixture
registry and tests native Docker runtime outcomes. The production CI job
runs these scripts; local environments without Docker/kind cannot execute
them. The published release is untouched during branch tests.

## Corpus validation

`scripts/discover-corpus.py` samples current public Docker Hub repository
metadata and records distinct pinned digest references (metadata discovery,
not scans). `scripts/benchmark-corpus.py` independently scans bounded inputs
and records resolved immutable references, statuses, timing and finding
codes. Public-image results without runtime ground truth are coverage
measurements, not accuracy claims. For reproducible comparisons use pinned
references and the existing controlled native/synthetic benchmarks.

To require both native runtime and exact deployment evidence, configure
`runtime_policy_hashes` (platform to the independently approved augmented
runtime-policy hash), `runtime_mode` (exit or health) and optional
`runtime_attestations` (key `linux/amd64@sha256:...` to signed augmented
image-only report envelope). Registry-native referrers can supply the
runtime evidence too. The webhook checks both contracts; native runtime
evidence alone never authorizes a mutated Pod.


## Immutable external context and executable hooks

Use a trusted API snapshot of the exact immutable ConfigMaps and Secrets:
```sh
kubectl -n trial get configmap startup-config -o json > context.json
binwake check --abi --deployment defaulted-pod.json --container app --context-file context.json --format json "$IMAGE_AT_DIGEST"
```
A Kubernetes List snapshot can contain multiple resources. Bindings include the
object UID, namespace, immutable contents and PodSpec. For any Secret, provide
the same protected 32-byte HMAC key to signer and webhook using `--context-key`.
Secret-derived paths, hashes and diagnostic details are redacted from reports.
Use namespace-scoped, read-only resource-name RBAC in the Helm chart
(`contextResources`); no list or watch permission is needed. A Pod has aggregate context reference and byte limits; no-context Pods do not rely on context-key or registry lookups. Re-sign after
resource replacement or HMAC key rotation. Manage deletion/recreation of
immutable objects while Pods are using them: admission is a point-in-time
check, not a kubelet transaction. Unsupported projections, mutable data,
subPath, mount overlap, nonportable environment names, projected physical-origin semantics and fsGroup ownership changes fail closed. Scoped projected archives are inspected within a bounded metadata budget.

Executable startup/readiness/liveness probes and postStart/preStop hooks are
statically checked as separate launch chains. Their exit behavior, HTTP/TCP/gRPC
service readiness and application semantics need independent runtime tests.

## Operations and additional targets

The chart has two replicas by default, a rolling strategy, disruption budget
and soft hostname spreading. Enable optional scheduled-node verification
explicitly. `/metrics` exposes low-cardinality outcomes and durations;
`/readyz` checks trusted policy and TLS availability. TLS leaf certificates reload from projected files; the existing valid pair remains ready during an invalid replacement until expiration, and `binwake_admission_tls_reload_ok` signals the replacement problem. Rotate the CA bundle
separately using overlapping trust roots. Configure `requestTimeoutSeconds`
and `maxInflight` within enforced bounds. For keyless mode, use
`deploy/Dockerfile.admission-keyless` with independently verified native
executables, `cosignPath: /cosign`, and an appropriate request timeout.
The operator must keep the Cosign binary, trust material and registry
credentials protected.

Deep ELF inspection now recognizes little-endian RISC-V double/soft-float,
PPC64LE ELFv2, and big-endian s390x baseline ABI, including GNU symbol
versions and relocation metadata. Unsupported ABI variants remain
inconclusive. The controlled cross-compiler/QEMU job is an independent
emulated oracle, not native hardware certification. `--target-kernel`
binds a declared kernel version to the scan policy, and known modern
x86-64 glibc cache HWCAPS entries and direct hardware-capability directories can be selected with `--amd64-level`. The operator must match the declared CPU/kernel profile to actual runtime hosts; node architecture labels alone do not establish exact CPU features.
Known exact `glibc.pthread.rseq=0/1` settings are neutral for ELF search; other tunables and hardware masks remain inconclusive. Unknown hardware capabilities, custom loader paths, arbitrary ISA
extensions and unmodeled musl version semantics remain inconclusive.

The real-image corpus workflow scans all 550 pinned catalog references in
11 independently checkpointed shards. It records unavailable images,
coverage, PASS/FAIL/INCONCLUSIVE and exact scanner binary SHA-256; it distinguishes registry root resolution, target manifests and observed layer bytes. It does
not infer accuracy from catalog counts or execute arbitrary public images.
Use controlled native/emulated fixtures for differential accuracy.
