# Recorded validation evidence

Source: [implementation commit](https://github.com/Jothirmai/binwake/commit/6185d99c5c55a433e3b7e2d9df9730e1a121c9be), Git tree `7e79de8f2d611407a6eb3b195e268bc197bebf78`. The local tested build reports `v3.0.0-dev.84af96f`; the published implementation commit has the identical Git tree. No release or tag was created.

- [Structural benchmark](contract-benchmark.json): all 224 predeclared labels matched (48 pass, 128 fail, 48 inconclusive); four case shards preserve all records. Tare and CST are measured with explicitly defined configurations, not scored as general-purpose competitors.
- [Native compiled controls](native-oracle-amd64.log) and [cross-tool output](native-benchmark-amd64.json): missing versioned symbol detected, including COPY-relocation alias controls. Native oracle executes only locally generated trusted test programs.
- [Pinned registry controls](registry/summary.json): five immutable references, six platform results, two failures and four passes.
- [Race checks](race.log), [parser fuzz checks](fuzz.log), [final ABI fuzzer](abi-final-fuzz.log), [release archive checksums](release-checksums.log), [native release smoke](release-smoke.log), [contract smoke](contract-smoke.log).
- [Cache microbenchmark](cache-benchmark.log): cache-friendly in-process test, not a remote-registry speed claim.
- Local Go vet and module integrity checks succeeded. Action shell smoke was also exercised locally for exit codes 0, 1 and 2 and JUnit/SARIF report output.

See the [validation methodology](../../v3-validation.md) and [startup contract guide](../../startup-contract.md) for scope and limitations. This evidence was generated on Linux AMD64. Native ARM64 hosted CI, an external Cosign registry and a live Kubernetes installation must be evaluated separately; the local HTTPS AdmissionReview smoke does not attest full cluster behavior.
