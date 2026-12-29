# Startup compatibility contract

Development candidate. The published v1 release is unchanged. See the [production-readiness extension](production-readiness.md) for the newer canonical deployment binding, strict admission, lifecycle, persistent cache, runtime and architecture options. This guide describes the original seven-phase interfaces; use the extension where behavior differs. Binwake does
not execute the inspected image, emulate CPU instructions, or guarantee that
an application will boot. A PASS establishes only the selected static contract;
INCONCLUSIVE (exit 2) blocks a strict gate. FAIL (exit 1) indicates a
definite violation of the modeled contract.

## Phase 1: ABI availability

```sh
binwake check --abi --platform linux/amd64 --amd64-level 2 --format json "$IMAGE"
```

`--abi` enables the v2 dynamic dependency and GNU-version checks. It additionally
parses bounded file-backed ELF64 metadata (SysV/GNU hash, dynamic symbols,
GNU version indices, REL/RELA/PLT relocation symbol indices, AMD64/ARM64 COPY
relocations and GNU x86 ISA-needed notes) without relying on section headers.
It inventories exported symbol names and declared versions in each resolved
process dependency graph. A strong referenced symbol absent from that
inventory is `ABI_SYMBOL_MISSING`. A name present with ambiguous version/default
binding is INCONCLUSIVE. Weak undefined references do not require a provider.
COPY relocation storage is not mistaken for the provider of its own value; aliases of COPY storage retain their declared version without requiring a second independent copy.

`--amd64-level 1|2|3|4` declares the target x86-64 ISA level. A higher
explicit GNU ISA requirement fails. An elevated requirement without target
level is INCONCLUSIVE. Absence of a GNU ISA requirement does **not** prove
the instruction stream is baseline-compatible. ARM64 instruction extensions,
full relocation semantics, TLS/IFUNC execution, dynamic symbol interposition,
actual type/size/layout of exported objects, loader namespaces, unmodeled
unmodeled hardware-capability search, and arbitrary dynamic loading remain outside
the contract. A version-definition match alone is not a symbol match.

## Phase 2: expanded binary coverage

```sh
binwake check --abi --scope /app,/opt/venv,/opt/java "$IMAGE"
binwake check --dependencies --plugins /opt/lib/native.so \
  --plugin-loader /lib64/ld-linux-x86-64.so.2 "$IMAGE"
```

Scope paths are clean absolute image paths. ELF objects in their final
layered filesystem (including Python extensions, Node native modules,
native libraries in JAR/WAR files and ordinary shared objects) are checked
for native architecture. ELF executables with a program loader are also
checked as secondary dependency roots when dependency mode is enabled.
Results use distinct scope roles, not startup-chain roles. The scan does
not assume a dormant file is loaded by the entrypoint.

Archive handling is bounded (16 MiB file and expansion budget per top-level
archive, 2 nested levels, 2048 members; no extraction). A foreign native
member of a fat JAR is INCONCLUSIVE by default because runtime selection is
unknown. Use `--strict-archive-architecture` only when policy forbids all
foreign members. Unsupported archive metadata is INCONCLUSIVE. Scope
inspection is limited to 4096 ELF objects, 64 secondary executable roots,
and bounded graph evidence; limits do not silently pass.

Explicit `--plugins` plus `--plugin-loader` model independent shared-object
dependency roots under the specified loader and image environment. This is
not a complete Python/Node/Java runtime or dlopen model. With ABI mode,
a plugin symbol absent from the independent inventory is INCONCLUSIVE
because the host process may provide it. Archive members receive header
architecture checks, not general dependency closure; the explicit plugin
option requires an actual filesystem object.

## Phase 3: deployment context

```sh
binwake check --abi --shell-delegation --deployment rendered.yaml \
  --container worker --format json "$IMAGE"
```

Input is bounded rendered Kubernetes YAML or JSON, including multi-document
Helm output. Supported kinds: Pod, Deployment, StatefulSet, DaemonSet,
ReplicaSet, Job and CronJob. Select a unique regular or init container by
name (one container may be selected automatically). The image field must
be pinned to the same SHA-256 **root** digest being scanned. An OCI layout's
index digest may differ from a registry image manifest digest.

The selected container's command, args, literal env overrides, working
directory, node architecture and numeric launch identity are considered.
A node architecture selector narrows the scan and requires that platform.
Named users and incomplete numeric UID:GID information are INCONCLUSIVE
when permissions are requested. `--permissions` works independently of
Kubernetes. UID/GID, executable/read mode bits, working directory and
actual traversed canonical/symlink directories are checked. With an
explicit non-escalating, drop-ALL capabilities, Strict supplementary
group policy, mode-bit denial is a definite contract failure. Without that
known context, uncertain mode access is INCONCLUSIVE.

Unverified mounts overlapping the launch path produce `DEPLOYMENT_MOUNT_SHADOWS_STARTUP`; other unbound external mounts, envFrom/valueFrom, unresolved variable expansion, node affinity and runtime classes produce INCONCLUSIVE. Immutable ConfigMap/Secret resources can be independently snapshot-bound with explicit external-context checks; projected physical-origin semantics, mutable data, arbitrary volumes, kernel/security policies and application initialization are not inferred. Executable probe and lifecycle chain checks are static, not proof of successful health outcomes. The canonical complete PodSpec plus selected container role and name is represented by `contract_hash`. See the production extension for API defaulting and strict admission.

Example rendered workload (substitute your real digest):

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
spec:
  selector:
    matchLabels:
      app: worker
  template:
    metadata:
      labels:
        app: worker
    spec:
      nodeSelector:
        kubernetes.io/arch: amd64
      securityContext:
        runAsUser: 2000
        runAsGroup: 2000
        supplementalGroupsPolicy: Strict
      containers:
      - name: worker
        image: registry.example.com/team/worker@sha256:REPLACE_WITH_64_HEX_DIGITS
        command: ["/app/worker"]
        securityContext:
          allowPrivilegeEscalation: false
          capabilities:
            drop: [ALL]
```

## Phase 4: regression and layer evidence

```sh
binwake check --abi --format json --baseline "$BASELINE" "$CANDIDATE" > comparison.json
binwake compare --baseline baseline.json --candidate candidate.json
```

For local layouts use `check --baseline-layout OLD --layout NEW --format json`.
The first command reuses verified layer evidence between scans. Comparisons
require a passing baseline, matching tool version and scan policy, and
unambiguous platform results. Compare image-only reports when the
deployment digest changes. The report includes changed startup paths,
process/edge identities, object hashes and OCI layer digests. Known
whiteouts or replacements can supply exact removal-layer evidence for
explicit missing paths. The diagnostic history is bounded; absent
candidate-chain evidence is **not** asserted to be deletion. Guidance
does not invent Dockerfile source lines.

## Phase 5: signed evidence and admission

A trusted versioned scanner can produce an in-toto v1 statement with a
custom startup-contract predicate. Protect the scan job, signing key,
expected policy hash, and public key. Signing a supplied JSON report does
not authenticate who ran the scan: never sign reports from an untrusted
producer. A PASS is not a general container safety certificate.

```sh
# Scan by digest from the trusted build job.
binwake check --abi --require-platforms linux/amd64,linux/arm64 \
  --format json "$IMAGE" > report.json
# A trial key; production keys should be managed by your organization's signing service.
openssl genpkey -algorithm ED25519 -out private.pem
openssl pkey -in private.pem -pubout -out public.pem
binwake attest --report report.json --key private.pem > envelope.json
binwake verify --attestation envelope.json --key public.pem \
  --digest "$EXPECTED_DIGEST" --policy-hash "$EXPECTED_POLICY_HASH" \
  --platforms linux/amd64,linux/arm64 \
  --checks startup,dependencies,gnu-versions,symbol-availability
```

The verifier enforces the expected digest, policy hash, context hash
(empty for image-only), required platforms/checks, trusted key, signature,
and passing report. The custom Ed25519 envelope is not a Cosign DSSE
envelope. It signs the exact statement bytes with a domain separator. Use
`--contract-hash` when verifying a deployment-bound report externally.
The action exposes a versioned binary path to generate a predicate or sign
the report with the matching build. Never print private keys.

For registry-managed attestations, export the custom predicate and use
your existing Cosign infrastructure:

```sh
binwake predicate --report report.json > predicate.json
cosign attest --key cosign.key --type https://github.com/Jothirmai/binwake/startup-contract/v1 \
  --predicate predicate.json "$IMAGE"
cosign verify-attestation --key cosign.pub \
  --type https://github.com/Jothirmai/binwake/startup-contract/v1 "$IMAGE"
```

Cosign verifies the signed artifact; a policy consumer must also enforce
the expected subject digest, predicate report status, protected policy
hash, platform set, check set and (if applicable) contract hash. The
predicate export is tested locally; the external Cosign service/registry
workflow is not exercised by Binwake's test suite.

### Kubernetes admission webhook

The optional native HTTPS webhook defaults to deployment-bound enforcement. To reproduce the legacy image-only gate in this section, explicitly set `"mode":"image"`. See the production extension for strict deployment evidence. Supply a
protected, operator-provisioned JSON policy with a trusted policy hash,
required platform/check lists, and an envelope for each approved digest:

```json
{
  "mode": "image",
  "policy_hash": "sha256:REPLACE_WITH_APPROVED_POLICY_HASH",
  "platforms": ["linux/amd64", "linux/arm64"],
  "checks": ["startup", "dependencies", "symbol-availability"],
  "attestations": {
    "sha256:REPLACE_WITH_APPROVED_IMAGE_DIGEST": {
      "payload": "BASE64_FROM_ENVELOPE_JSON",
      "signature": "BASE64_FROM_ENVELOPE_JSON"
    }
  }
}
```

```sh
binwake admission --policy policy.json --key public.pem \
  --tls-cert tls.crt --tls-key tls.key --listen :8443
# Offline AdmissionReview test (exit 0 allow, 1 deny, 2 invalid).
binwake admission --policy policy.json --key public.pem --request review.json
```

It validates the policy on startup, evaluates regular/init/ephemeral
container images in Pod CREATE/UPDATE requests, requires a supported
architecture node selector and digest references, and denies absent,
tampered or policy-incompatible evidence. It in this legacy example uses locally provisioned attestations (the production extension supports registry discovery), does not validate the admitted Pod against a rendered
deployment's exact raw-byte hash, and rejects deployment-bound evidence in
this image-only gate. Keep evidence refreshed through a protected distribution workflow; policy files are reloaded on access at the configured interval. HTTPS is required; restrict
network reachability to the API server. The test suite exercises actual
TLS on loopback, not a live cluster.

Example opt-in ValidatingWebhookConfiguration (requires an operator-managed
Deployment/Service named `binwake-admission`, TLS CA, and evidence mount).
Review cluster version and policies before applying. Label only trial
namespaces `binwake-startup-contract=enforce` after staging verification.

```yaml
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: binwake-startup-contract
webhooks:
- name: startup-contract.binwake.example.com
  admissionReviewVersions: ["v1"]
  sideEffects: None
  failurePolicy: Fail
  timeoutSeconds: 5
  namespaceSelector:
    matchLabels:
      binwake-startup-contract: enforce
  clientConfig:
    service:
      namespace: binwake-system
      name: binwake-admission
      path: /validate
      port: 443
    caBundle: REPLACE_WITH_BASE64_CA
  rules:
  - apiGroups: [""]
    apiVersions: ["v1"]
    resources: ["pods", "pods/ephemeralcontainers"]
    operations: ["CREATE", "UPDATE"]
    scope: Namespaced
```

## Phase 6: scale and integrations

`--cache` is an in-process capped cache of integrity-verified immutable layer
metadata. Cache keys include compressed digest, size, media type, DiffID and
parser feature selection; cache hits consume the same logical bytes, entries
and metadata budgets. A separate persistent compressed-byte cache is available; cached bytes are revalidated and parsed on every hit. `--baseline`/ `--baseline-layout` automatically shares it across
both scans. `--parallel 1..4` bounds concurrent platform inspection and
preserves result order. Per-image limits still apply; memory can increase
with concurrency. AMD64/ARM64 Linux remain the fully modeled deep-ABI targets; the production extension adds explicit architecture-only RISC-V 64, PPC64LE and S390X.

`--format json|text|junit|sarif`; use `render --report report.json --format junit|sarif`
to convert without a rescan. SARIF deliberately records container paths as
properties, not fabricated repository source locations. The composite action
adds safe job summaries, annotations and report outputs. See
[CI integrations](ci-integrations.md).

## Phase 7: evidence

See [validation](v3-validation.md) for the test matrix, reproducible commands,
competitor scope and recorded limitations. Continue using native runtime
smoke tests for behavior not proven by static inspection.
