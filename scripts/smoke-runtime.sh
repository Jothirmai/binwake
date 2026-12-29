#!/usr/bin/env bash
set -euo pipefail
bin="$(realpath "${1:?versioned binary}")"
base="$(cd "$(dirname "$0")/.."; pwd)"
tmp="$(mktemp -d)"
pid=''
images=()
cleanup(){ if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true;wait "$pid" 2>/dev/null || true;fi; for image in "${images[@]}";do docker image rm "$image" >/dev/null 2>&1||true;done;rm -rf "$tmp"; }
trap cleanup EXIT
command -v docker >/dev/null
arch="$(go env GOARCH)"
port="$(python3 - <<'PY'
import socket
with socket.socket() as s:s.bind(("127.0.0.1",0));print(s.getsockname()[1])
PY
)"
addr="127.0.0.1:$port"
(cd "$base";go build -o "$tmp/registry" scripts/fixture-registry.go)
"$tmp/registry" "$addr" > "$tmp/registry.log" 2>&1 & pid=$!
for i in {1..50};do if curl -fsS "http://$addr/v2/" >/dev/null 2>&1;then break;fi;kill -0 "$pid";sleep .1;done
printf 'package main\nimport "os"\nfunc main(){if len(os.Args)>1 {os.Exit(7)}}\n' > "$tmp/main.go"
CGO_ENABLED=0 go build -o "$tmp/app" "$tmp/main.go"
cat > "$tmp/Dockerfile" <<'DOCKER'
FROM scratch
COPY app /app
ENTRYPOINT ["/app"]
DOCKER
for case in pass fail volume;do
  if [[ "$case" == fail ]];then echo 'CMD ["fail"]' >> "$tmp/Dockerfile";fi
  if [[ "$case" == volume ]]; then sed -i '/CMD /d' "$tmp/Dockerfile"; echo 'VOLUME ["/data"]' >> "$tmp/Dockerfile";fi
  tag="$addr/fixture:$case";images+=("$tag")
  docker build -t "$tag" "$tmp"
  docker push "$tag" > "$tmp/push.log"
  digest="$addr/fixture@$(grep -Eo 'digest: sha256:[0-9a-f]{64}' "$tmp/push.log" | tail -1 | cut -d' ' -f2)"
  docker pull "$digest" >/dev/null
  "$bin" check --abi --platform "linux/$arch" --require-platforms "linux/$arch" --format json "$digest" > "$tmp/$case-static.json"
  set +e
  "$bin" runtime --trusted-image --image "$digest" --platform "linux/$arch" --report "$tmp/$case-static.json" > "$tmp/$case-runtime.json"
  rc=$?
  set -e
  if [[ "$case" == pass ]];then [[ "$rc" == 0 ]];elif [[ "$case" == fail ]];then [[ "$rc" == 1 ]];else [[ "$rc" == 2 ]];fi
  if [[ "$case" == pass ]];then
    "$bin" target-profile > "$tmp/target.json"
    "$bin" check --abi --shell-analysis --target-profile "$tmp/target.json" --format json "$digest" > "$tmp/extended.json"
    printf '%s\n' '{"schema_version":1,"args":["declared-test"]}' > "$tmp/profile.json"
    "$bin" runtime --trusted-image --image "$digest" --platform "linux/$arch" --report "$tmp/$case-static.json" --unresolved-report "$tmp/extended.json" --profile "$tmp/profile.json" --mode exit --expect-exit 7 > "$tmp/profile-runtime.json"
    python3 - "$tmp/profile-runtime.json" <<'PYTEST'
import json,sys
v=json.load(open(sys.argv[1]))
assert v["status"] == v["static_status"] == v["extended_status"] == "PASS",v
assert v["execution"] == "native" and v["exit_code"] == 7 and "report" not in v,v
assert v["profile_hash"].startswith("sha256:"),v
PYTEST
  fi
done
echo 'Actual native Docker runtime verified trusted success, application exit failure and unsafe declared volume refusal'
