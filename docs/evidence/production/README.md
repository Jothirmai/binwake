# Production verification evidence — 2026-12-29

This directory records independently reproducible controls and actual public-registry scan outcomes. It deliberately distinguishes discovery from scanning, and static inspection from a runtime oracle.

## Source and tests

- Initial production implementation: [f204ae3](https://github.com/Jothirmai/binwake/commit/f204ae3b3471f879f9b67b7061d0246930118151), exact source tree `549306bb3bd73632ac257969970809178c733401`. Binary version `v4.0.0-dev.f170f7b`.
- Follow-up ABI and seed correction: [5d4e3ec](https://github.com/Jothirmai/binwake/commit/5d4e3ecc12b19fc0c8ccfdae016a654d6d92d2a2), exact source tree `2c100b57d854b3c83163a30e9ad6b3d32fb937f6`. Final regression binary version `v4.0.0-dev.8700068`.
- Scratch integration correction: [349b1c2](https://github.com/Jothirmai/binwake/commit/349b1c2d721bdbb97ea5db76af42a8f8be4c1a96). CI builds the admission executable statically and reports Pod diagnostics if Helm installation fails. [Initial hosted run](https://github.com/Jothirmai/binwake/actions/runs/52410045508) passed both architecture suites, GitHub Action smoke, and the live Docker differential runtime check, but timed out at Helm installation; the original scratch test supplied a dynamically linked binary. See the corrected commit's hosted checks for live integration status.

Local source checks: module verification, vet, 3 shuffled race repetitions, six bounded fuzz targets, release and contract smoke tests, native compiled ELF runtime controls and CPU-profile controls passed. Five Linux release architectures were cross-built and their SHA-256 archives checked; valid archive installation succeeded and an intentionally wrong hash was rejected. The additional ABI correction passed module verification/vet, race checks, ABI fuzzing, all native runtime-oracle controls (including version-zero undefined and COPY relocation controls), and release/contract smoke tests. The full 224-case synthetic contract suite again matched every expected label.

## Independent public images

- `corpus-catalog.json`, `corpus-index-*.json`, `corpus-refs.txt`: **550 distinct registry digest targets across 30 repository names**, discovered from public Docker Hub tag metadata. No discovery failure. The original seed is preserved as `catalog-seed.txt`. **These are not 550 successful scans.**
- `corpus-amd64.json` and `corpus-arm64.json`: 60 initial platform attempts, 50 PASS and 10 INCONCLUSIVE; no independent runtime labels. Two obsolete official-library tags failed resolution on both architectures.
- `vendor-amd64.json` and `vendor-arm64.json`: corrected vendor-published Consul and Vault references passed all four additional attempts. The active seed file now uses these vendor references. Total initial + vendor attempts: 64, 54 PASS, 10 INCONCLUSIVE. Excluding the obsolete unresolved inputs, 54 of the 60 intended platform scans passed and six remained inconclusive.
- `corpus-inconclusive-diagnostics.json` records the original details for Ruby, Amazon Linux and Rocky Linux. `audit-target-diagnostics.json` records the follow-up probes: the Rocky strong version-zero reference handling was corrected, but on AMD64 an elevated CPU target is needed, and even with v3 the cache can depend on kernel or hardware properties. ARM64 similarly encounters an unresolved loader-cache property. Ruby has GNU version dependencies under musl, intentionally unsupported. These are not false success reports.
- A real Python Alpine image exposed the need to bound relocation count independently of symbol count. The pinned image passed on both platforms after the fix.

The catalog can be scanned in bounded batches, e.g. `python3 scripts/benchmark-corpus.py --binwake ./binwake --refs docs/evidence/production/corpus-refs.txt --output corpus.json --platform linux/amd64 --limit 550 --jobs 2`. This may require considerable bandwidth and time. Repeat with ARM64 as needed; no arbitrary registry images are executed.

## Controlled comparative benchmark

`contract-benchmark.json` and the referenced case shards record 224 generated structural controls (repeated fault families, not 224 independent production images). Binwake matched 224/224 intended startup-contract labels: 48 PASS, 128 FAIL and 48 INCONCLUSIVE. Tare and container-structure-test comparison configurations matched 48/224 and 96/224 respectively; these are scoped to this benchmark's contract and configured checks, not a universal product ranking. `final-contract.json` records the complete repeat of the scanner's labels following the ABI correction (224/224). Timing and memory are observed on a single host and should not be generalized to other environments.

## Limits

No claim of universal application startup or arbitrary instruction safety. Unmodeled native plugin loading, glibc hardware/kernel-dependent cache selection and musl GNU version binding remain conservative. Additional architectures have header-level support only where deep ABI is not modeled. External live OIDC keyless signing and an actual production cluster rollout are not covered by local tests; the webhook currently verifies the Ed25519 evidence format.


### Phase-four full catalog validation

The build at `befde8a7e0d028f2f5edf9737c6d9caafa45c266` completed all 11
read-only corpus shards: [workflow 52413804937](https://github.com/Jothirmai/binwake/actions/runs/52413804937).
There are 550 unique inputs and 550 matching resolved pinned roots, with 454
PASS, 8 FAIL (required platform absent), and 88 INCONCLUSIVE. The individual
rows are in `phase4-round1-corpus-{1,2,3}.jsonl`; the provenance and aggregate
are in `phase4-round1-summary.json`. The controlled native, Docker, kind,
OIDC and extra-architecture emulated checks are independently recorded in
[CI 52413804051](https://github.com/Jothirmai/binwake/actions/runs/52413804051).
This is static coverage, not a runtime accuracy claim for arbitrary public
images. Subsequent source hardening is validated separately.


The second round completed all 550 again and identified 14 regressions to
INCONCLUSIVE caused by an overbroad GLIBC_TUNABLES guard for official MongoDB
images. See `phase4-round2-differential.json` and the dedicated regression
fixtures; the known pthread restartable-sequence flag is now distinguished from
CPU and loader search tunables. The corpus workflow reports per-shard changes
against the committed first full run.
