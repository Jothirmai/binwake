#!/usr/bin/env bash
set -euo pipefail
bin="$(realpath "${1:?versioned binwake executable}")"
base="$(cd "$(dirname "$0")/..";pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
printf 'package main\nfunc main(){}\n' > "$tmp/app.go"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v3 go build -o "$tmp/amd64" "$tmp/app.go"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOARM64=v8.2,crypto go build -o "$tmp/arm64" "$tmp/app.go"
python3 - "$base" "$tmp" <<'PY'
import pathlib,runpy,sys
base,tmp=map(pathlib.Path,sys.argv[1:])
m=runpy.run_path(str(base/"scripts/benchmark-contract.py"))
for arch in ("amd64","arm64"):
 m["layout"](tmp/(arch+"-layout"),arch,[("app",(tmp/arch).read_bytes(),0o755)])
PY
check(){ local expect="$1" arch="$2";shift 2;local rc
 set +e
 "$bin" check --abi --platform "linux/$arch" --format json --layout "$tmp/$arch-layout" "$@" > "$tmp/report.json"
 rc=$?
 set -e
 python3 - "$tmp/report.json" "$expect" "$rc" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]));assert sys.argv[2]==sys.argv[3],d
print(d["status"],[f["code"] for r in d["results"] for f in r["findings"]])
PY
}
check 2 amd64
check 1 amd64 --amd64-level 2
check 0 amd64 --amd64-level 3
check 2 arm64
check 1 arm64 --arm64-target v8.0
check 1 arm64 --arm64-target v8.2
check 0 arm64 --arm64-target v8.2,crypto
