#!/usr/bin/env bash
set -euo pipefail
binary="$(realpath "${1:?path to binwake executable}")"
base="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
pid=""
trap 'if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true;wait "$pid" 2>/dev/null || true;fi;rm -rf "$tmp"' EXIT
python3 "$base/scripts/smoke-registry.py" "$tmp/address" >"$tmp/registry.log" 2>&1 &
pid=$!
for i in {1..100}; do [[ -s "$tmp/address" ]] && break;kill -0 "$pid";sleep .05;done
ref="$(cat "$tmp/address")"
python3 "$base/scripts/export-fixture-oci.py" "$ref" "$tmp/image.tar"
cat >"$tmp/policy.json" <<'JSON'
{"platform":"linux/amd64","assertions":[{"kind":"path-type","target":"/app","value":"file"},{"kind":"path-mode","target":"/app","value":"0755"},{"kind":"entrypoint","value":"[\"/app\"]"},{"kind":"path-absent","target":"/missing"}],"max_discarded_payload_bytes":0}
JSON
"$binary" check --policy-file "$tmp/policy.json" --format json --oci-archive "$tmp/image.tar" >"$tmp/report.json"
"$binary" render --report "$tmp/report.json" --format cyclonedx >"$tmp/observed.json"
"$binary" check --policy-file "$tmp/policy.json" --format json "$ref:pass" >"$tmp/registry.json"
python3 - "$tmp" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])
a,b,c=[json.loads((p/name).read_text()) for name in ["report.json","registry.json","observed.json"]]
assert a["status"]==b["status"]=="PASS"
assert a["policy_hash"]==b["policy_hash"] and a["results"]==b["results"]
assert a["results"][0]["layer_accounting"]["discarded_payload_bytes"]==0
assert {"startup","image-assertions","layer-payload-budget"}.issubset(a["checks"])
assert c["bomFormat"]=="CycloneDX" and c["specVersion"]=="1.6" and c["compositions"][0]["aggregate"]=="incomplete"
assert any(x["type"]=="file" and x["name"]=="/app" for x in c["components"])
PY
printf '{"assertions":[{"kind":"path-absent","target":"/app"}]}' >"$tmp/fail.json"
set +e
"$binary" check --policy-file "$tmp/fail.json" --oci-archive "$tmp/image.tar" >"$tmp/fail.txt"
rc=$?
set -e
[[ "$rc" == 1 ]];grep -q IMAGE_ASSERTION_MISMATCH "$tmp/fail.txt"
echo 'Competitive features: offline archive parity, policy enforcement, payload accounting and CycloneDX export verified'
