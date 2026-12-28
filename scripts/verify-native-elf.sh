#!/usr/bin/env bash
# Build ELF controls with the native toolchain, but never execute the payloads.
set -euo pipefail
binary="$(realpath "${1:?path to binwake executable}")"
base="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
case "$(uname -m)" in
  x86_64) arch=amd64; loader=/lib64/ld-linux-x86-64.so.2 ;;
  aarch64) arch=arm64; loader=/lib/ld-linux-aarch64.so.1 ;;
  *) echo "Unsupported native architecture" >&2; exit 2 ;;
esac
mkdir -p "$tmp/good" "$tmp/bad"
printf 'int fixture_value(void) { return 42; }\n' > "$tmp/lib.c"
printf 'BINWAKE_2 { global: fixture_value; local: *; };\n' > "$tmp/good.map"
printf 'BINWAKE_1 { global: fixture_value; local: *; };\n' > "$tmp/bad.map"
for variant in good bad; do
  gcc -shared -fPIC -nostdlib -fno-stack-protector -Wl,-soname,libfixture.so \
    -Wl,--version-script,"$tmp/$variant.map" -o "$tmp/$variant/libfixture.so" "$tmp/lib.c"
done
cat > "$tmp/main.c" <<'C'
extern int fixture_value(void);
void _start(void) {
    volatile int result = fixture_value();
    (void)result;
    for (;;) {}
}
C
gcc -nostdlib -no-pie -fno-stack-protector -Wl,--dynamic-linker,"$loader" \
  -Wl,-rpath,/lib -o "$tmp/app" "$tmp/main.c" -L"$tmp/good" -lfixture
# Copy immutable bytes into private OCI fixtures with no runtime invocation.
python3 - "$base" "$tmp" "$arch" "$loader" <<'PY'
import json,pathlib,runpy,sys
base,root,arch,loader=sys.argv[1:]
root=pathlib.Path(root)
m=runpy.run_path(str(pathlib.Path(base)/"scripts/smoke-registry.py"))
machine=62 if arch=="amd64" else 183

def write(name,files):
    desc=m["image"](arch,machine,files=files)
    out=root/name
    blobs=out/"blobs"/"sha256"
    blobs.mkdir(parents=True)
    for digest,(body,_) in m["objects"].items():
        (blobs/digest.split(":")[1]).write_bytes(body)
    (out/"index.json").write_text(json.dumps({"schemaVersion":2,"mediaType":m["I"],"manifests":[desc]}))
    (out/"oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')

common=[("app",(root/"app").read_bytes(),0o755),(loader.lstrip("/"),pathlib.Path(loader).read_bytes(),0o755)]
for variant in ("good","bad","missing"):
    files=list(common)
    if variant!="missing":
        files.append(("lib/libfixture.so",(root/variant/"libfixture.so").read_bytes(),0o644))
    write("layout-"+variant,files)
PY
verify() {
  local expected="$1" code="$2" control="$3" rc
  set +e
  "$binary" check --dependencies --require-platforms "linux/$arch" --format json --layout "$tmp/layout-$control" > "$tmp/report.json"
  rc=$?
  set -e
  python3 - "$tmp/report.json" "$expected" "$rc" "$code" "$control" <<'PY'
import json,sys
report=json.load(open(sys.argv[1]))
expected,actual=int(sys.argv[2]),int(sys.argv[3])
codes=[f["code"] for r in report["results"] for f in r["findings"]]
assert expected==actual and sys.argv[4] in codes, report
print(sys.argv[5],report["status"],codes)
PY
}
verify 0 STARTUP_DEPENDENCIES_MATCH good
verify 1 LIBRARY_VERSION_MISMATCH bad
verify 1 LIBRARY_MISSING missing
echo "Native compiled ELF version controls passed for $arch"
