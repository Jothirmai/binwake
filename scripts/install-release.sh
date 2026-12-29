#!/usr/bin/env bash
# Verify an explicitly trusted archive hash before extracting only the binary.
set -euo pipefail
archive="${1:?archive path}"
expected="${2:?trusted SHA-256}"
output="${3:?destination binary path}"
[[ "$expected" =~ ^[0-9a-f]{64}$ ]] || { echo "invalid archive SHA-256" >&2; exit 2; }
actual="$(sha256sum -- "$archive" | cut -d' ' -f1)"
[[ "$actual" == "$expected" ]] || { echo "release archive SHA-256 mismatch" >&2; exit 2; }
tmp="$(mktemp "${output}.XXXXXX")"
trap 'rm -f -- "$tmp"' EXIT
# No archive paths are extracted into the filesystem.
tar -xOzf "$archive" -- binwake > "$tmp"
[[ -s "$tmp" ]] || { echo "empty release executable" >&2; exit 2; }
chmod 0755 "$tmp"
mv -f -- "$tmp" "$output"
