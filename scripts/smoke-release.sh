#!/usr/bin/env bash
# Check the actual packaged executable using only the local fixture registry.
set -euo pipefail
binary="$(realpath "${1:?path to binwake executable}")"
base="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
pid=""
cleanup() { if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$tmp"; }
trap cleanup EXIT
python3 "$base/scripts/smoke-registry.py" "$tmp/address" > "$tmp/registry.log" 2>&1 &
pid=$!
for i in {1..100}; do [[ -s "$tmp/address" ]] && break; kill -0 "$pid"; sleep 0.05; done
[[ -s "$tmp/address" ]]
ref="$(cat "$tmp/address")"
mkdir -p "$tmp/docker"
export DOCKER_CONFIG="$tmp/docker"
verify() {
  local expected="$1" status="$2" tag="$3" rc
  shift 3
  set +e
  "$binary" check --format json "$@" "$ref:$tag" >"$tmp/report.json"
  rc=$?
  set -e
  [[ "$rc" == "$expected" ]] || { cat "$tmp/report.json"; echo "expected exit $expected, got $rc" >&2; return 1; }
  python3 - "$tmp/report.json" "$status" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r["schema_version"] == 1 and r["status"] == sys.argv[2], r
assert r["results"], r
print(r["status"], r["image"])
PY
}
verify 0 PASS pass
verify 1 FAIL fail
verify 2 INCONCLUSIVE inconclusive
verify 1 FAIL multi
verify 0 PASS multi --platform linux/amd64
verify 1 FAIL multi --platform linux/arm64
verify 0 PASS dependencies-pass --dependencies
verify 1 FAIL dependencies-fail --dependencies
verify 0 PASS dependencies-fail
verify 0 PASS shell-pass --shell-delegation
verify 1 FAIL shell-fail --shell-delegation
verify 1 FAIL pass --require-platforms linux/amd64,linux/arm64
echo 'All release executable smoke tests passed'
