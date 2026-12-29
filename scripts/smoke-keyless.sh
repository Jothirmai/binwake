#!/usr/bin/env bash
# Real OIDC certificate and transparency log; only a disposable loopback image.
set -euo pipefail
bin="$(realpath "${1:?versioned scanner}")"
base="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
pid=''
tag=''
cleanup(){ if [[ -n "$pid" ]];then kill "$pid" 2>/dev/null || true;wait "$pid" 2>/dev/null || true;fi; if [[ -n "$tag" ]];then docker image rm "$tag" >/dev/null 2>&1 || true;fi;rm -rf "$tmp"; }
trap cleanup EXIT
: "${GITHUB_WORKFLOW_REF:?real Actions OIDC required}" "${ACTIONS_ID_TOKEN_REQUEST_URL:?OIDC permission required}"
arch="$(go env GOARCH)"
port="$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')"
addr="127.0.0.1:$port";repo="$addr/fixture";tag="$repo:local"
(cd "$base";go build -o "$tmp/registry" scripts/fixture-registry.go)
"$tmp/registry" "$addr" > "$tmp/registry.log" 2>&1 & pid=$!
for i in {1..50}; do if curl -fsS "http://$addr/v2/" >/dev/null 2>&1; then break;fi; kill -0 "$pid"; sleep .1; done
mkdir "$tmp/image"
printf 'package main\nfunc main(){}\n' > "$tmp/main.go"
CGO_ENABLED=0 go build -o "$tmp/image/app" "$tmp/main.go"
printf 'FROM scratch\nCOPY app /app\nENTRYPOINT ["/app"]\n' > "$tmp/image/Dockerfile"
docker build -t "$tag" "$tmp/image"
docker push "$tag" > "$tmp/push.log"
digest="$repo@$(grep -Eo 'digest: sha256:[0-9a-f]{64}' "$tmp/push.log" | tail -1 | cut -d' ' -f2)"
identity="https://github.com/$GITHUB_WORKFLOW_REF"
issuer="https://token.actions.githubusercontent.com"
python3 - "$tmp" "$digest" "$arch" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);pod={"kind":"Pod","apiVersion":"v1","metadata":{"name":"fixture","namespace":"trial"},"spec":{"nodeSelector":{"kubernetes.io/arch":sys.argv[3]},"automountServiceAccountToken":False,"containers":[{"name":"fixture","image":sys.argv[2]}]}}
(p/"pod.json").write_text(json.dumps(pod))
review={"kind":"AdmissionReview","apiVersion":"admission.k8s.io/v1","request":{"uid":"fixture","operation":"CREATE","resource":{"version":"v1","resource":"pods"},"object":pod}}
(p/"request.json").write_text(json.dumps(review))
pod["spec"]["containers"][0]["command"]=["/missing"]
(p/"mutated.json").write_text(json.dumps(review))
PY
"$bin" check --abi --deployment "$tmp/pod.json" --container fixture --format json "$digest" > "$tmp/report.json"
"$bin" predicate --report "$tmp/report.json" > "$tmp/predicate.json"
cosign attest --yes --type https://github.com/Jothirmai/binwake/startup-contract/v1 --predicate "$tmp/predicate.json" "$digest"
python3 - "$tmp" "$arch" "$repo" "$identity" "$issuer" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);r=json.loads((p/"report.json").read_text())
policy={"mode":"deployment","platforms":["linux/"+sys.argv[2]],"policy_hash":r["policy_hash"],"checks":["startup","dependencies","symbol-availability"],"registry_repositories":[sys.argv[3]],"keyless_identity":sys.argv[4],"keyless_issuer":sys.argv[5]}
(p/"policy.json").write_text(json.dumps(policy))
policy["keyless_identity"]+=".untrusted"
(p/"wrong.json").write_text(json.dumps(policy))
PY
"$bin" admission --policy "$tmp/policy.json" --request "$tmp/request.json" --cosign-path "$(command -v cosign)" --request-timeout 25s > "$tmp/accepted.json"
for args in "policy.json mutated.json" "wrong.json request.json"; do
 read -r policy request <<< "$args"
 set +e
 "$bin" admission --policy "$tmp/$policy" --request "$tmp/$request" --cosign-path "$(command -v cosign)" --request-timeout 25s > "$tmp/denied.json"
 rc=$?;set -e;[[ "$rc" == 1 ]]
done
echo "Real GitHub OIDC and Sigstore verification accepted the exact contract and denied mutated contract and wrong identity"
