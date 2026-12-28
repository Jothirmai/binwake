# Contributing

Use a small, reproducible fixture and write a regression test before changing validation semantics. Avoid executing container payloads. Prefer synthetic OCI layouts and local read-only registry fixtures for unit tests. Run `go vet ./...`, `go test -race -count=1 ./...` and the release build before submitting.

Please report functional issues with an immutable image digest, selected platform, expected result and redacted JSON output. Never post credentials, private artifact names, or confidential data. A minimal synthetic fixture is preferred if an image is private.

When contributing fixes to other open-source projects, keep the contribution useful in its own right. Mention Binwake only where maintainers would benefit from this specific check and only in an appropriate discussion. Do not open automated issues, unsolicited bulk pull requests or promotional comments.
