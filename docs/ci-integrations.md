# CI integrations

Use the versioned candidate binary from a reviewed source commit or a
verified release archive. The development features are not part of the
published v1 Marketplace release. Keep existing runtime smoke tests.

All examples assume an authorized, digest-pinned image in `IMAGE`, a
protected CI configuration, a Linux runner, and a versioned `binwake` on
PATH. They run the same CLI and retain JSON/JUnit/SARIF evidence. Configure
registry authentication using standard Docker credentials before scanning.
Do not store registry or signing credentials in reports.

## GitHub Actions

Pin the action to the reviewed commit SHA, not a mutable branch in production.
The composite exposes `report`, `junit`, `sarif`, `binary`, and `exit-code`.
It prints a compact summary and emits annotations on FAIL/INCONCLUSIVE.
Use your existing artifact retention step if reports should outlive the run.

```yaml
- name: Verify startup contract
  id: binwake
  uses: Jothirmai/binwake@REPLACE_WITH_REVIEWED_COMMIT_SHA
  with:
    image: ${{ env.IMAGE }}
    abi: 'true'
    require-platforms: linux/amd64,linux/arm64
    parallel: '2'
    cache: 'true'
```

For a rendered workload, add `deployment: rendered.yaml` and
`container: worker` (workspace-relative path), and use the target platform.

## GitLab CI

```yaml
binwake:
  stage: test
  script:
    - |
      rc=0
      binwake check --abi --require-platforms linux/amd64,linux/arm64 --format json "$IMAGE" > report.json || rc=$?
      binwake render --report report.json --format junit > report.xml
      binwake render --report report.json --format sarif > report.sarif
      exit "$rc"
  artifacts:
    when: always
    paths: [report.json, report.sarif]
    reports:
      junit: report.xml
```

## Jenkins

```groovy
stage('Startup compatibility') {
  steps {
    script {
      int rc = sh(returnStatus: true, script: '''
        rc=0
        binwake check --abi --require-platforms linux/amd64,linux/arm64 --format json "$IMAGE" > report.json || rc=$?
        binwake render --report report.json --format junit > report.xml || exit 2
        binwake render --report report.json --format sarif > report.sarif || exit 2
        exit "$rc"
      ''')
      archiveArtifacts artifacts: 'report.json,report.sarif', allowEmptyArchive: false
      junit 'report.xml'
      if (rc != 0) { error("Binwake exit code: ${rc}") }
    }
  }
}
```

## Azure DevOps

```yaml
steps:
- bash: |
    rc=0
    binwake check --abi --require-platforms linux/amd64,linux/arm64 --format json "$IMAGE" > report.json || rc=$?
    binwake render --report report.json --format junit > report.xml || exit 2
    binwake render --report report.json --format sarif > report.sarif || exit 2
    exit "$rc"
  displayName: Check startup compatibility
  env:
    IMAGE: $(IMAGE)
- task: PublishTestResults@2
  condition: always()
  inputs:
    testResultsFormat: JUnit
    testResultsFiles: report.xml
- publish: report.json
  artifact: binwake-report
  condition: always()
- publish: report.sarif
  artifact: binwake-sarif
  condition: always()
```

Prefer passing pipeline variables as environment variables where possible
and do not interpolate untrusted input into shell programs. The GitHub
composite is covered by this repository's action-smoke workflow. The other
CI snippets are portable CLI examples, not hosted integration tests.
