#!/usr/bin/env bash
# End-to-end report, diff, signature and AdmissionReview controls.
set -euo pipefail
bin="$(realpath "${1:?path to versioned binwake executable}")"
base="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
pid=''
trap 'if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$tmp"' EXIT
python3 - "$base" "$tmp" <<'PY'
import pathlib,runpy,sys
base,tmp=map(pathlib.Path,sys.argv[1:])
m=runpy.run_path(str(base/"scripts/benchmark-contract.py"))
for case,files,_,_,startup,user in m["cases"]("amd64",0):
    if case in ("native-match","wrong-architecture"):
        m["layout"](tmp/case,"amd64",files,startup,user)
PY
"$bin" check --abi --scope / --permissions --platform linux/amd64 --format json --layout "$tmp/native-match" > "$tmp/report.json"
"$bin" render --format junit --report "$tmp/report.json" > "$tmp/report.xml"
"$bin" render --format sarif --report "$tmp/report.json" > "$tmp/report.sarif"
"$bin" predicate --report "$tmp/report.json" > "$tmp/predicate.json"
openssl genpkey -algorithm ED25519 -out "$tmp/private.pem"
openssl pkey -in "$tmp/private.pem" -pubout -out "$tmp/public.pem"
"$bin" attest --key "$tmp/private.pem" --report "$tmp/report.json" > "$tmp/envelope.json"
read -r digest policy < <(python3 - "$tmp/report.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1])); print(r["root_digest"],r["policy_hash"])
PY
)
"$bin" verify --attestation "$tmp/envelope.json" --key "$tmp/public.pem" --digest "$digest" --policy-hash "$policy" --platforms linux/amd64 --checks startup,dependencies,symbol-availability,scope-architecture,launch-permissions > "$tmp/verified.json"
if "$bin" verify --attestation "$tmp/envelope.json" --key "$tmp/public.pem" --digest "sha256:$(printf '%064d' 0)" --policy-hash "$policy" --platforms linux/amd64 --checks startup >/dev/null 2>&1; then
  echo 'wrong digest accepted' >&2; exit 1
fi
python3 - "$tmp" <<'PY'
import json,pathlib,sys,xml.etree.ElementTree as ET
p=pathlib.Path(sys.argv[1]);r=json.loads((p/"report.json").read_text());digest=r["root_digest"]
envelope=json.loads((p/"envelope.json").read_text())
policy={"mode":"image","policy_hash":r["policy_hash"],"platforms":["linux/amd64"],"checks":["startup","dependencies","symbol-availability"],"attestations":{digest:envelope}}
(p/"policy.json").write_text(json.dumps(policy))
for name,image in (("allow","example.invalid/app@"+digest),("deny","example.invalid/app:latest")):
    review={"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":name,"operation":"CREATE","resource":{"group":"","version":"v1","resource":"pods"},"object":{"kind":"Pod","spec":{"nodeSelector":{"kubernetes.io/arch":"amd64"},"containers":[{"image":image}]}}}}
    (p/(name+".json")).write_text(json.dumps(review))
assert ET.parse(p/"report.xml").getroot().attrib["failures"]=="0"
assert json.loads((p/"report.sarif").read_text())["version"]=="2.1.0"
assert json.loads((p/"verified.json").read_text())["subject"][0]["digest"]["sha256"]==digest.split(":")[1]
PY
"$bin" admission --policy "$tmp/policy.json" --key "$tmp/public.pem" --request "$tmp/allow.json" > "$tmp/allowed.json"
set +e
"$bin" admission --policy "$tmp/policy.json" --key "$tmp/public.pem" --request "$tmp/deny.json" > "$tmp/denied.json"
rc=$?
set -e
[[ "$rc" == 1 ]]
# Actual HTTPS webhook, locally trusted ephemeral certificate. No cluster access.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' -addext 'subjectAltName=IP:127.0.0.1' -keyout "$tmp/tls-key.pem" -out "$tmp/tls-cert.pem" > /dev/null 2>&1
port="$(python3 - <<'PY'
import socket
with socket.socket() as s:
    s.bind(("127.0.0.1",0));print(s.getsockname()[1])
PY
)"
"$bin" admission --policy "$tmp/policy.json" --key "$tmp/public.pem" --listen "127.0.0.1:$port" --tls-cert "$tmp/tls-cert.pem" --tls-key "$tmp/tls-key.pem" > "$tmp/webhook.log" 2>&1 &
pid=$!
for i in {1..50}; do
  if curl -fsS --max-time 2 --cacert "$tmp/tls-cert.pem" -H 'Content-Type: application/json' --data-binary "@$tmp/allow.json" "https://127.0.0.1:$port/validate" > "$tmp/https-allowed.json" 2>/dev/null; then break; fi
  kill -0 "$pid"; sleep .05
done
curl -fsS --max-time 2 --cacert "$tmp/tls-cert.pem" -H 'Content-Type: application/json' --data-binary "@$tmp/deny.json" "https://127.0.0.1:$port/validate" > "$tmp/https-denied.json"
set +e
"$bin" check --abi --platform linux/amd64 --format json --baseline-layout "$tmp/native-match" --layout "$tmp/wrong-architecture" > "$tmp/compare.json"
rc=$?
set -e
[[ "$rc" == 1 ]]
python3 - "$tmp" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])
for filename,allowed in (("allowed.json",True),("denied.json",False),("https-allowed.json",True),("https-denied.json",False)):
    r=json.loads((p/filename).read_text())
    assert r["response"]["allowed"]==allowed
c=json.loads((p/"compare.json").read_text())
assert c["comparison"]["status"]=="FAIL"
assert any(x["kind"]=="STATUS_CHANGED" for x in c["comparison"]["changes"])
PY
echo 'Startup contract CLI, signed evidence, explicit digest rejection, offline and HTTPS admission, and comparison controls passed.'
