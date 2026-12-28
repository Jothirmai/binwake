#!/usr/bin/env bash
# Build trusted ELF controls with the native toolchain; optional native runtime oracle only executes these generated binaries.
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
mkdir -p "$tmp/good" "$tmp/bad" "$tmp/symbol"
printf 'int fixture_global = 42; extern int fixture_alias __attribute__((weak, alias("fixture_global"))); int fixture_value(void) { return 42; }\n' > "$tmp/lib.c"
printf 'BINWAKE_2 { global: fixture_value; fixture_global; fixture_alias; local: *; };\n' > "$tmp/good.map"
printf 'BINWAKE_1 { global: fixture_value; fixture_global; fixture_alias; local: *; };\n' > "$tmp/bad.map"
for variant in good bad; do
  gcc -shared -fPIC -nostdlib -fno-stack-protector -Wl,-soname,libfixture.so \
    -Wl,--version-script,"$tmp/$variant.map" -o "$tmp/$variant/libfixture.so" "$tmp/lib.c"
done
printf 'int different_symbol(void) { return 7; }\n' > "$tmp/symbol.c"
printf 'BINWAKE_2 { global: different_symbol; local: *; };\n' > "$tmp/symbol.map"
gcc -shared -fPIC -nostdlib -fno-stack-protector -Wl,-soname,libfixture.so \
   -Wl,--version-script,"$tmp/symbol.map" -o "$tmp/symbol/libfixture.so" "$tmp/symbol.c"
cat > "$tmp/main.c" <<'C'
extern int fixture_value(void);
void _start(void) {
    long result = fixture_value() == 42 ? 0 : 1;
#if defined(__x86_64__)
    __asm__ volatile("syscall" : : "a"(60L), "D"(result) : "rcx", "r11", "memory");
#elif defined(__aarch64__)
    register long x0 __asm__("x0") = result;
    register long x8 __asm__("x8") = 93;
    __asm__ volatile("svc 0" : : "r"(x0), "r"(x8) : "memory");
#endif
    __builtin_unreachable();
}
C
gcc -nostdlib -no-pie -fno-stack-protector -Wl,--dynamic-linker,"$loader" \
  -Wl,-rpath,/lib -o "$tmp/app" "$tmp/main.c" -L"$tmp/good" -lfixture
# A COPY relocation must not be treated as an export satisfying itself.
sed 's/extern int fixture_value(void);/extern int fixture_global; extern int fixture_alias;/; s/fixture_value() == 42/(fixture_global == 42 \&\& fixture_alias == 42)/' "$tmp/main.c" > "$tmp/copy.c"
gcc -nostdlib -no-pie -fno-pie -fno-stack-protector -Wl,--dynamic-linker,"$loader" \
  -Wl,-rpath,/lib -o "$tmp/copy-app" "$tmp/copy.c" -L"$tmp/good" -lfixture
readelf -rW "$tmp/copy-app" | grep -q 'COPY'
# Linker-produced dynamic symbols sometimes have a zero GNU version index
# despite being strong undefined references (e.g. Rocky Linux bash/tputs).
# Use the same compiled control with its import version index reset, and test
# independent runtime resolution against a present and absent provider.
for variant in app copy-app; do
python3 - "$tmp/$variant" "$tmp/zero-version-$variant" <<'PYELF'
import pathlib,struct,sys
src,out=map(pathlib.Path,sys.argv[1:]);data=bytearray(src.read_bytes())
assert data[:6]==b"\x7fELF\x02\x01"
shoff=struct.unpack_from("<Q",data,40)[0]
ents,num=struct.unpack_from("<HH",data,58)
sections=[struct.unpack_from("<IIQQQQIIQQ",data,shoff+i*ents) for i in range(num)]
vers=next(s for s in sections if s[1]==0x6fffffff) # SHT_GNU_versym
sym=sections[vers[6]];strings=sections[sym[6]]
assert sym[1]==11 and sym[9]==24
copy=src.name=="copy-app"
# Find the actual COPY relocation's symbol index rather than assuming which
# alias the linker selects. Machine 62 (amd64) uses 5, 183 (arm64) uses 1024.
copy_indices=set()
if copy:
    machine=struct.unpack_from("<H",data,18)[0];copy_type={62:5,183:1024}[machine]
    for section in sections:
        if section[1] in (4,9) and section[6]==vers[6]:
            for pos in range(section[4],section[4]+section[5],section[9]):
                info=struct.unpack_from("<Q",data,pos+8)[0]
                if info&0xffffffff==copy_type:copy_indices.add(info>>32)
matched=False
for i in range(sym[5]//24):
    off=sym[4]+i*24;name=struct.unpack_from("<I",data,off)[0]+strings[4]
    if (copy and i in copy_indices) or (not copy and data[name:data.index(0,name)]==b"fixture_value"):
        assert data[off+4]>>4==1 and (struct.unpack_from("<H",data,off+6)[0]!=0)==copy
        assert struct.unpack_from("<H",data,vers[4]+2*i)[0]&0x7fff>1
        struct.pack_into("<H",data,vers[4]+2*i,0);matched=True
assert matched
out.write_bytes(data);out.chmod(0o755)
PYELF
done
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
for variant in ("good","bad","missing","symbol"):
    files=list(common)
    if variant!="missing":
        files.append(("lib/libfixture.so",(root/variant/"libfixture.so").read_bytes(),0o644))
    write("layout-"+variant,files)
    if variant in ("good","symbol"):
        copy_files=[("app",(root/"copy-app").read_bytes(),0o755),*files[1:]]
        write("layout-copy-"+variant,copy_files)
        zero_files=[("app",(root/"zero-version-app").read_bytes(),0o755),*files[1:]]
        write("layout-zero-"+variant,zero_files)
        zero_copy_files=[("app",(root/"zero-version-copy-app").read_bytes(),0o755),*files[1:]]
        write("layout-zero-copy-"+variant,zero_copy_files)
PY
verify() {
  local expected="$1" code="$2" control="$3" rc
  shift 3
  set +e
  "$binary" check --dependencies "$@" --require-platforms "linux/$arch" --format json --layout "$tmp/layout-$control" > "$tmp/report.json"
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
verify 0 STARTUP_DEPENDENCIES_MATCH symbol
verify 0 ABI_SYMBOL_INVENTORY_MATCH good --abi
verify 1 ABI_SYMBOL_MISSING symbol --abi
verify 0 ABI_SYMBOL_INVENTORY_MATCH copy-good --abi
verify 1 ABI_SYMBOL_MISSING copy-symbol --abi
verify 0 ABI_SYMBOL_INVENTORY_MATCH zero-good --abi
verify 1 ABI_SYMBOL_MISSING zero-symbol --abi
verify 0 ABI_SYMBOL_INVENTORY_MATCH zero-copy-good --abi
verify 1 ABI_SYMBOL_MISSING zero-copy-symbol --abi
# The oracle is separate from Binwake; only locally compiled controlled
# source is executed, never registry images or extracted image binaries.
if [[ "${BINWAKE_NATIVE_ORACLE:-0}" == 1 ]]; then
  for variant in good bad symbol missing; do
    mkdir -p "$tmp/$variant"
    set +e
    timeout 5s env LD_BIND_NOW=1 "$loader" --library-path "$tmp/$variant" "$tmp/app" > "$tmp/runtime-$variant.log" 2>&1
    rc=$?
    set -e
    if [[ "$variant" == good ]]; then [[ "$rc" == 0 ]]; else [[ "$rc" != 0 && "$rc" != 124 ]]; fi
    echo "Native runtime oracle $variant exit=$rc"
  done
  for variant in good symbol; do
    set +e
    timeout 5s env LD_BIND_NOW=1 "$loader" --library-path "$tmp/$variant" "$tmp/copy-app" > "$tmp/runtime-copy-$variant.log" 2>&1
    rc=$?
    set -e
    if [[ "$variant" == good ]]; then [[ "$rc" == 0 ]]; else [[ "$rc" != 0 && "$rc" != 124 ]]; fi
    echo "Native runtime oracle copy-$variant exit=$rc"
  done
  for app in zero-version-app zero-version-copy-app; do
    for variant in good symbol; do
      set +e
      timeout 5s env LD_BIND_NOW=1 "$loader" --library-path "$tmp/$variant" "$tmp/$app" > "$tmp/runtime-$app-$variant.log" 2>&1
      rc=$?
      set -e
      if [[ "$variant" == good ]]; then [[ "$rc" == 0 ]]; else [[ "$rc" != 0 && "$rc" != 124 ]]; fi
      echo "Native runtime oracle $app-$variant exit=$rc"
    done
  done
fi
if [[ -n "${BINWAKE_NATIVE_BENCHMARK_OUTPUT:-}" ]]; then
  python3 - "$base" "$tmp" "$arch" "$binary" "$BINWAKE_NATIVE_BENCHMARK_OUTPUT" "${BINWAKE_TARE_BINARY:-}" "${BINWAKE_CST_BINARY:-}" <<'PY'
import json, pathlib, runpy, sys
base,root,arch,binary,out,tare,cst=sys.argv[1:]
m=runpy.run_path(str(pathlib.Path(base)/"scripts/benchmark-contract.py"))
rows=[]
for variant,expected in (("good","PASS"),("bad","FAIL"),("missing","FAIL"),("symbol","FAIL")):
    layout=pathlib.Path(root)/("layout-"+variant)
    row={"case":variant,"arch":arch,"expected":expected,
         "binwake_v2_checks":m["measure"](binary,layout,arch,["--dependencies"]),
         "binwake_abi":m["measure"](binary,layout,arch,["--abi"])}
    if tare:
        row["tare_scan"]=m["measure"](tare,layout,arch,[],tare=True)
    if cst:
        row["cst_tar"]=m["measure_cst"](cst,layout,arch,True)
    rows.append(row)
pathlib.Path(out).write_text(json.dumps(rows,indent=2)+"\n")
print(json.dumps(rows,indent=2))
PY
fi
echo "Native compiled ELF version and relocation-symbol controls passed for $arch"
