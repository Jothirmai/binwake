# v1.0.0 local release verification — 2026-12-29 (IST)

The release candidate was built using Go 1.27.5 on Linux AMD64. Before implementing this project, the upstream DataDog/tare warning-preservation regression was reproduced and fixed independently (patch supplied separately).

## Verification

| Check | Result |
|---|---|
| go mod verify | PASS |
| go vet ./... | PASS |
| go test -count=1 -v ./... | PASS (55 parent/subtest PASS records including fuzz seed cases) |
| go test -race -count=1 -cover ./... | PASS (CLI 75.4%, library 71.8% statement coverage) |
| ELF header fuzzing, 8 seconds, 2 workers | PASS (53,651 executions, 19 new interesting inputs) |
| Linux AMD64 and ARM64 release build | PASS; statically linked native ELF files |
| SHA-256 checksums | PASS |
| Repeat build archive SHA-256 comparison | Identical |
| Packaged AMD64 binary version | v1.0.0 |
| Four pinned known-bad and corrected OCI layout snapshots, packaged AMD64 binary | PASS; expected exit codes 1, 0, 1, 0 |
| Four pinned public immutable references, packaged AMD64 binary | PASS; expected exit codes 1, 0, 1, 0 |
| Local loopback registry read-only authentication fixture | PASS |
| Workflow YAML parsing and shell syntax | PASS |

See [validation.md](validation.md) for the inputs, competitor scope, and reproduction command. Raw validation logs and offline JSON reports are in evidence/. Offline JSON records show their original local fixture paths; those large image layouts are not bundled. The public image references can be verified again using the supplied opt-in script. No target image code was executed.

## Extended verification — 2026-12-29 (IST)

- Repeated all tests five times with randomized ordering and the race detector: PASS.
- Extended ELF parser fuzzing for 30 seconds, two workers: 387,265 executions with 28 new interesting inputs; PASS.
- Packaged AMD64 executable against a local fixture registry: all six cases passed (valid, wrong architecture, no startup command, multi-platform plus both platform filters).
- Ran the actual composite Action shell body with local runner variables: PASS, FAIL and INCONCLUSIVE each returned the required 0, 1 and 2 status, produced the corresponding JSON report, and set both outputs correctly.
- CI has native AMD64 and ARM64 runner jobs, and a composite Action smoke job. A version is published only after all three jobs succeed on main.
- The v1.0.0 [hosted CI run](https://github.com/Jothirmai/binwake/actions/runs/52378164472) subsequently succeeded, including native AMD64 and ARM64 execution, Action smoke tests and release publication.

## v1.0.1 local verification — 2026-12-29 (IST)

- A regression test against v1.0.0 reproduced six false aggregate PASS results for incomplete/missing platform information and empty nested indexes, and one incorrectly definitive FAIL. The patch makes such paths inconclusive rather than silently dropping them. All eight subtests, including a valid omitted optional platform object control, now pass.
- Module integrity and go vet: PASS. Three randomized race-detector runs: PASS (CLI 75.4%, library 72.2% coverage).
- ELF-header fuzzing, 10 seconds, two workers: 114,025 executions; PASS.
- Executed the actual composite Action shell locally against five fixture cases: pass, definite failure, inconclusive, tiny resource budget (inconclusive), and explicit large budgets (pass). All exit codes and JSON reports matched.
- Hosted CI must pass before v1.0.1 is released. Local results are not a substitute for native hosted testing.
- The default resource ceilings remain unchanged; Action callers can now override them explicitly, as already supported by the CLI.

## Remaining limitations and gates

- The separate Tare patch was locally checked and submitted as [DataDog/tare PR #22](https://github.com/DataDog/tare/pull/22). Its Docker-dependent integration suite was not run locally; upstream hosted checks report action required.
- Validate naming with a formal trademark search if commercial use is planned. The name was screened preliminarily, not legally cleared.
- User adoption, maintainer acceptance, and hiring outcomes remain unverified.

The project validates a bounded static native startup contract. It is not a comprehensive container runtime, supply-chain security, vulnerability, or shared-library scanner. An inconclusive result blocks promotion by default; a PASS is not a guarantee of successful runtime startup.
