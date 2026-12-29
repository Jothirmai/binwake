#!/usr/bin/env bash
# Own isolated kind cluster only. Never use the caller's existing kubeconfig.
set -euo pipefail
bin="$(realpath "${1:?versioned native executable}")"
base="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
cluster="binwake-test-$(python3 -c 'import secrets;print(secrets.token_hex(4))')"
export KUBECONFIG="$tmp/kubeconfig"
forward_pid=""
cleanup(){ if [[ -n "$forward_pid" ]]; then kill "$forward_pid" 2>/dev/null || true; fi; kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; docker image rm "$cluster:local" >/dev/null 2>&1 || true; rm -rf "$tmp"; }
trap cleanup EXIT
for exe in kind kubectl helm docker openssl readelf; do command -v "$exe" >/dev/null || { echo "$exe unavailable"; exit 2; }; done
arch="$(go env GOARCH)"
[[ "$arch" == amd64 || "$arch" == arm64 ]]
if readelf -lW "$bin" | grep -qE '^[[:space:]]+INTERP[[:space:]]'; then
  echo 'Scratch admission image requires a statically linked scanner (CGO_ENABLED=0)' >&2
  exit 1
fi
kind create cluster --name "$cluster" --wait 120s --kubeconfig "$KUBECONFIG"
mkdir -p "$tmp/image"
cp "$bin" "$tmp/image/binwake"
cp /etc/ssl/certs/ca-certificates.crt "$tmp/image/"
docker build -f "$base/deploy/Dockerfile.admission" -t "$cluster:local" "$tmp/image"
kind load docker-image "$cluster:local" --name "$cluster"
kubectl create namespace binwake-system
kubectl create namespace binwake-trial
# Generate a known local OCI fixture; no inspected image is executed in this test.
python3 - "$base" "$tmp" "$arch" <<'PY'
import pathlib,runpy,sys
base,tmp=map(pathlib.Path,sys.argv[1:3]);arch=sys.argv[3]
m=runpy.run_path(str(base/"scripts/benchmark-contract.py"))
for case,files,_,_,startup,user in m["cases"](arch,0):
    if case=="native-match":
        m["layout"](tmp/"fixture",arch,files,startup,user)
        (tmp/"probe").write_bytes(files[0][1][:-1]+b"\xff")
PY
"$bin" check --platform "linux/$arch" --format json --layout "$tmp/fixture" > "$tmp/base.json"
digest="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["root_digest"])' "$tmp/base.json")"
kubectl -n binwake-trial create configmap startup-config --from-literal=BINARY=/app --from-file="probe=$tmp/probe"
kubectl -n binwake-trial patch configmap startup-config --type=merge -p '{"immutable":true}'
kubectl -n binwake-trial create secret generic startup-secret --from-literal=TOKEN=fixture-token-not-a-real-secret
kubectl -n binwake-trial patch secret startup-secret --type=merge -p '{"immutable":true}'
openssl rand -out "$tmp/key" 32
kubectl -n binwake-system create secret generic context-hmac --from-file="$tmp/key"
kubectl -n binwake-trial get configmap/startup-config secret/startup-secret -o json > "$tmp/context.json"
cat > "$tmp/pod.yaml" <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: fixture
  namespace: binwake-trial
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  nodeSelector:
    kubernetes.io/arch: $arch
  containers:
  - name: fixture
    image: example.invalid/fixture@$digest
    command: ["/app"]
    envFrom:
    - configMapRef:
        name: startup-config
    env:
    - name: TOKEN
      valueFrom:
        secretKeyRef:
          name: startup-secret
          key: TOKEN
    volumeMounts:
    - name: startup
      mountPath: /config
      readOnly: true
    readinessProbe:
      exec:
        command: ["/config/probe"]
  volumes:
  - name: startup
    configMap:
      name: startup-config
      items:
      - key: probe
        path: probe
        mode: 493
YAML
kubectl create --dry-run=server -f "$tmp/pod.yaml" -o json > "$tmp/defaulted.json"
"$bin" check --abi --deployment "$tmp/defaulted.json" --context-file "$tmp/context.json" --context-key "$tmp/key" --container fixture --format json --layout "$tmp/fixture" > "$tmp/report.json"
openssl genpkey -algorithm ED25519 -out "$tmp/private.pem"
openssl pkey -in "$tmp/private.pem" -pubout -out "$tmp/public.pem"
"$bin" attest --key "$tmp/private.pem" --report "$tmp/report.json" > "$tmp/envelope.json"
python3 - "$tmp" "$arch" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);r=json.loads((p/"report.json").read_text())
(p/"policy.json").write_text(json.dumps({"mode":"deployment","platforms":["linux/"+sys.argv[2]],"policy_hash":r["policy_hash"],"checks":["startup","dependencies","symbol-availability"],"attestations":{r["contract_hash"]:json.loads((p/"envelope.json").read_text())}}))
PY
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=binwake-test-ca' -keyout "$tmp/ca.key" -out "$tmp/ca.crt" >/dev/null 2>&1
printf 'subjectAltName=DNS:binwake-admission.binwake-system.svc\nextendedKeyUsage=serverAuth\n' > "$tmp/tls.ext"
make_leaf(){
 openssl req -newkey rsa:2048 -nodes -subj '/CN=binwake-admission.binwake-system.svc' -keyout "$tmp/$1.key" -out "$tmp/$1.csr" >/dev/null 2>&1
 openssl x509 -req -in "$tmp/$1.csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -set_serial "$2" -days 1 -extfile "$tmp/tls.ext" -out "$tmp/$1.crt" >/dev/null 2>&1
}
make_leaf tls 1
make_leaf rotated 2
kubectl -n binwake-system create configmap binwake-policy --from-file="$tmp/policy.json"
kubectl -n binwake-system create secret generic binwake-public --from-file="$tmp/public.pem"
kubectl -n binwake-system create secret tls binwake-tls --cert="$tmp/tls.crt" --key="$tmp/tls.key"
ca="$(base64 -w0 "$tmp/ca.crt")"
helm lint "$base/deploy/helm/binwake" --set-string "image=$cluster:local" --set-string "caBundle=$ca"
if ! helm upgrade --install binwake "$base/deploy/helm/binwake" -n binwake-system --set-string "image=$cluster:local" --set-string "caBundle=$ca" --set-string publicKeySecret=binwake-public --set replicas=2 --set verifyScheduledNodes=true --set 'contextResources.binwake-trial.configMaps[0]=startup-config' --set 'contextResources.binwake-trial.secrets[0]=startup-secret' --set contextKeySecret=context-hmac --wait --timeout 120s; then
  kubectl -n binwake-system get pods -o wide >&2 || true
  kubectl -n binwake-system describe pods >&2 || true
  kubectl -n binwake-system logs -l app.kubernetes.io/name=binwake --all-containers --tail=100 >&2 || true
  exit 1
fi
kubectl label namespace binwake-trial binwake-startup-contract=enforce
# Exact API-defaulted spec accepted, mutated command rejected via actual API admission.
sed 's|command: \["/app"\]|command: ["/does-not-exist"]|' "$tmp/pod.yaml" > "$tmp/mutated.yaml"
denied=false
for i in {1..20}; do
  if ! kubectl create --dry-run=server -f "$tmp/mutated.yaml" > "$tmp/denied.log" 2>&1 && grep -q 'no trusted fresh evidence\|no trusted Binwake evidence' "$tmp/denied.log";then
    denied=true;break
  fi
  sleep 1
done
[[ "$denied" == true ]] || { cat "$tmp/denied.log" >&2;echo 'mutated Pod not denied by Binwake' >&2;exit 1; }
kubectl create --dry-run=server -f "$tmp/pod.yaml" -o json > "$tmp/allowed.json"
# Real scheduled Pod metadata update must not re-authorize an unchanged launch.
kubectl create -f "$tmp/pod.yaml"
kubectl -n binwake-trial wait --for=jsonpath='{.spec.nodeName}' pod/fixture --timeout=60s
kubectl -n binwake-trial annotate pod fixture binwake-test=metadata-update
if kubectl -n binwake-trial set image pod/fixture fixture=example.invalid/fixture:untrusted > "$tmp/wrong-update.log" 2>&1; then
  echo 'Untrusted scheduled image update accepted' >&2; exit 1
fi
grep -q 'admission webhook.*denied\|denied the request' "$tmp/wrong-update.log"
# A legitimate scheduled spec mutation is still gated by fresh evidence.
kubectl -n binwake-trial get pod fixture -o json > "$tmp/scheduled.json"
python3 - "$tmp" <<'PY2'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]); pod=json.loads((p/"scheduled.json").read_text())
assert pod["spec"].pop("nodeName")
pod["spec"]["activeDeadlineSeconds"]=600
(p/"scheduled-normalized.json").write_text(json.dumps(pod))
PY2
"$bin" check --abi --deployment "$tmp/scheduled-normalized.json" --context-file "$tmp/context.json" --context-key "$tmp/key" --container fixture --format json --layout "$tmp/fixture" > "$tmp/update-report.json"
"$bin" attest --key "$tmp/private.pem" --report "$tmp/update-report.json" > "$tmp/update-envelope.json"
python3 - "$tmp" <<'PY2'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]); policy=json.loads((p/"policy.json").read_text()); r=json.loads((p/"update-report.json").read_text())
assert policy["policy_hash"]==r["policy_hash"]
policy["attestations"][r["contract_hash"]]=json.loads((p/"update-envelope.json").read_text())
(p/"policy.json").write_text(json.dumps(policy))
PY2
kubectl -n binwake-system create configmap binwake-policy --from-file="$tmp/policy.json" --dry-run=client -o yaml | kubectl apply -f -
updated=false
for i in {1..50};do
 if kubectl -n binwake-trial patch pod fixture --type=merge -p '{"spec":{"activeDeadlineSeconds":600}}' > "$tmp/update.log" 2>&1;then updated=true;break;fi
 sleep 2
done
[[ "$updated" == true ]] || { cat "$tmp/update.log";exit 1; }
# Bounded concurrent admission through both replicas, never execute an untrusted image.
sed 's/name: fixture$/name: fixture-other/' "$tmp/pod.yaml" | sed 's/^  - name: fixture-other$/  - name: fixture/' > "$tmp/load.yaml"
for n in {1..4}; do
 (for i in {1..4};do kubectl create --dry-run=server -f "$tmp/load.yaml" -o json >/dev/null;done) &
 jobs[$n]=$!
done
for pid in "${jobs[@]}";do wait "$pid";done
kubectl -n binwake-system get deployment binwake-admission -o jsonpath='{.status.readyReplicas}' | grep -qx '2'
echo 'Live kind API verified immutable context, executable probe, exact contract, scheduled metadata update, denied mutation and concurrent admission with two replicas'

# Rotate leaf certificates without changing CA trust or restarting either Pod.
before="$(kubectl -n binwake-system get pod -l app.kubernetes.io/name=binwake -o jsonpath='{range .items[*]}{.metadata.uid}{" "}{end}')"
kubectl -n binwake-system create secret tls binwake-tls --cert="$tmp/rotated.crt" --key="$tmp/rotated.key" --dry-run=client -o yaml | kubectl apply -f -
host=binwake-admission.binwake-system.svc
for pod in $(kubectl -n binwake-system get pods -l app.kubernetes.io/name=binwake -o name);do
 port="$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')"
 kubectl -n binwake-system port-forward "$pod" "$port:8443" > "$tmp/forward.log" 2>&1 & forward_pid=$!
 rotated=false
 for i in {1..50};do
   if serial="$(openssl s_client -connect "127.0.0.1:$port" -servername "$host" -CAfile "$tmp/ca.crt" -verify_return_error </dev/null 2>/dev/null | openssl x509 -noout -serial 2>/dev/null)" && [[ "$serial" == serial=02 ]];then rotated=true;break;fi
   sleep 2
 done
 [[ "$rotated" == true ]] || { cat "$tmp/forward.log";exit 1; }
 curl -fsS --noproxy '*' --resolve "$host:$port:127.0.0.1" --cacert "$tmp/ca.crt" "https://$host:$port/metrics" > "$tmp/metrics"
 grep -q '^binwake_admission_tls_reload_ok 1$' "$tmp/metrics"
 kill "$forward_pid";wait "$forward_pid" 2>/dev/null || true;forward_pid=''
done
after="$(kubectl -n binwake-system get pod -l app.kubernetes.io/name=binwake -o jsonpath='{range .items[*]}{.metadata.uid}{" "}{end}')"
[[ "$before" == "$after" ]]
kubectl create --dry-run=server -f "$tmp/load.yaml" >/dev/null
# New immutable identity with identical data cannot reuse the signed evidence.
kubectl -n binwake-trial delete secret startup-secret
kubectl -n binwake-trial create secret generic startup-secret --from-literal=TOKEN=fixture-token-not-a-real-secret
kubectl -n binwake-trial patch secret startup-secret --type=merge -p '{"immutable":true}'
if kubectl create --dry-run=server -f "$tmp/load.yaml" > "$tmp/replaced.log" 2>&1;then echo 'Replaced immutable Secret reused old evidence' >&2;exit 1;fi
grep -q 'no trusted fresh evidence' "$tmp/replaced.log"
echo 'Live kind API verified signed scheduled spec changes, HMAC-bound Secret identity, projected executable, two-replica TLS rotation and metrics'
