#!/usr/bin/env bash
# Opt-in, authorized registry reads only. No Docker daemon or image execution.
set -euo pipefail
binary="${1:-./binwake}"
verify() {
  local expected="$1" ref="$2" code
  set +e
  "$binary" check "$ref"
  code=$?
  set -e
  if [[ "$code" != "$expected" ]]; then
    echo "Unexpected result: expected $expected, got $code for $ref" >&2
    exit 1
  fi
}
verify 1 docker.io/calico/istio-ztunnel@sha256:5e5f9bef82e16e38833ddd37f92d14bcb232c7538e237cb87362380331294ea5
verify 0 docker.io/calico/istio-ztunnel@sha256:067c56226281b6324e2ab8a1716bce3b1d04ee9949704244e6a2a55a53b3f862
verify 1 docker.io/bitnami/minideb@sha256:e9e96c13cfec9f22f932d616c3fe0c2f843227ba118b205cd1e8959c97e9848c
verify 0 docker.io/bitnami/minideb@sha256:b7079b39e68eec9d784ac6eddcc1dbde7fd7f2084db7bb46a109ae3e5a623036
echo "All pinned public image checks matched expectations"
