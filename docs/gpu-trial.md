# Early GPU-infrastructure trial (report-only)

This is a low-friction proposed evaluation, not an independent team adoption.
Use Binwake on a repository's own immutable container image. Start by collecting
JSON output and time measurements without blocking deployment. Do not activate
the GPU preflight contract unless the target node evidence can be collected and
verified independently of the image builder.

A team may add a single trial job to its own CI after building and pushing an
image. Pin the scanner to a reviewed release or full commit digest; set the
registry digest from the build step, not a mutable tag:
```yaml
name: Binwake startup compatibility trial
on:
  workflow_dispatch:
    inputs:
      image:
        description: "Trusted immutable image reference (repository@sha256:...)"
        required: true
        type: string
permissions:
  contents: read
jobs:
  trial:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd
        with:
          repository: Jothirmai/binwake
          ref: fe290364ae74a0e3db4b2b3099fd4afe254838a1
      - uses: actions/setup-go@4a3601121dd01d1626a1e23e37211e3254c1c06c
        with:
          go-version: '1.27.5'
      - name: Report static startup compatibility
        env:
          IMAGE: ${{ inputs.image }}
        run: |
          set -euo pipefail
          [[ "$IMAGE" =~ @sha256:[a-f0-9]{64}$ ]] || exit 2
          CGO_ENABLED=0 go build -mod=readonly -o "$RUNNER_TEMP/binwake" ./cmd/binwake
          set +e
          "$RUNNER_TEMP/binwake" check --format json --abi --platform linux/amd64 \
            --require-platforms linux/amd64 "$IMAGE" > "$RUNNER_TEMP/binwake.json"
          result=$?
          set -e
          echo "Report-only trial exit: $result (0 PASS; 1 FAIL; 2 INCONCLUSIVE)"
          test -s "$RUNNER_TEMP/binwake.json"
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        if: always()
        with:
          name: binwake-report
          path: ${{ runner.temp }}/binwake.json
```
Adapt the platform and explicitly declared target kernel to the actual deployment,
and use approved registry authentication if needed. Do not upload driver bytes.
An engineering team should compare Binwake's results with a native runtime test
on its intended hardware, classify each finding, and decide whether to proceed
with gating. An individual or team must explicitly volunteer; no external
adoption is claimed.
