#!/usr/bin/env bash
set -euo pipefail
version="${1:-v1.0.0}"
if ! [[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$ ]]; then
  echo "invalid version" >&2; exit 2
fi
cd "$(dirname "$0")/.."
mkdir -p dist
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
for arch in amd64 arm64 riscv64 ppc64le s390x; do
  stage="$tmp/binwake-linux-$arch"
  mkdir -p "$stage"
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -mod=readonly -trimpath -buildvcs=false \
    -ldflags "-s -w -X main.version=$version" -o "$stage/binwake" ./cmd/binwake
  cp README.md LICENSE THIRD_PARTY_NOTICES.txt "$stage/"
  mkdir -p "$stage/docs"
  cp docs/validation.md docs/contributing.md docs/startup-contract.md docs/ci-integrations.md docs/v3-validation.md docs/production-readiness.md docs/competitive-validation.md docs/v2-validation.md docs/v2-roadmap.md "$stage/docs/"
  if [[ -f "docs/releases/$version.md" ]]; then
    mkdir -p "$stage/docs/releases"
    cp "docs/releases/$version.md" "$stage/docs/releases/"
  fi
  if [[ -d "docs/evidence/benchmarks/$version" ]]; then
    mkdir -p "$stage/docs/evidence/benchmarks"
    cp -R "docs/evidence/benchmarks/$version" "$stage/docs/evidence/benchmarks/"
  fi
  tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf - -C "$stage" binwake README.md LICENSE THIRD_PARTY_NOTICES.txt docs | gzip -n > "dist/binwake-${version}-linux-${arch}.tar.gz"
done
(cd dist && sha256sum "binwake-${version}-linux-amd64.tar.gz" "binwake-${version}-linux-arm64.tar.gz" "binwake-${version}-linux-riscv64.tar.gz" "binwake-${version}-linux-ppc64le.tar.gz" "binwake-${version}-linux-s390x.tar.gz" > checksums.txt)
