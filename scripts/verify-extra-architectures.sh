#!/usr/bin/env bash
set -euo pipefail
bin="$(realpath "${1:?versioned scanner}")"
arch="${2:?riscv64, ppc64le or s390x}"
base="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
case "$arch" in
 riscv64) triplet=riscv64-linux-gnu; loader=/lib/ld-linux-riscv64-lp64d.so.1; emulator=qemu-riscv64 ;;
 ppc64le) triplet=powerpc64le-linux-gnu; loader=/lib64/ld64.so.2; emulator=qemu-ppc64le ;;
 s390x) triplet=s390x-linux-gnu; loader=/lib/ld64.so.1; emulator=qemu-s390x ;;
 *) exit 2 ;;
esac
cc="$triplet-gcc"
mkdir -p "$tmp"/{good,bad,symbol,missing}
printf 'int fixture_value(void){return 42;}\n' > "$tmp/lib.c"
printf 'BINWAKE_2 {global:fixture_value;local:*;};\n' > "$tmp/good.map"
printf 'BINWAKE_1 {global:fixture_value;local:*;};\n' > "$tmp/bad.map"
printf 'int different_symbol(void){return 42;}\n' > "$tmp/symbol.c"
printf 'BINWAKE_2 {global:different_symbol;local:*;};\n' > "$tmp/symbol.map"
for variant in good bad symbol;do
 source="$tmp/lib.c";[[ "$variant" != symbol ]] || source="$tmp/symbol.c"
 "$cc" -nostdlib -shared -fPIC -fno-stack-protector -Wl,-soname,libfixture.so -Wl,--version-script,"$tmp/$variant.map" -o "$tmp/$variant/libfixture.so" "$source"
done
# No C library dependence: issue a known exit syscall on each architecture.
cat > "$tmp/main.c" <<'C'
extern int fixture_value(void);
void _start(void) {
 long result=fixture_value()==42?0:1;
#if defined(__riscv)
 register long a0 __asm__("a0")=result; register long a7 __asm__("a7")=93;
 __asm__ volatile("ecall"::"r"(a0),"r"(a7):"memory");
#elif defined(__powerpc64__)
 register long r0 __asm__("r0")=1; register long r3 __asm__("r3")=result;
 __asm__ volatile("sc"::"r"(r0),"r"(r3):"memory");
#elif defined(__s390x__)
 register long r2 __asm__("2")=result;
 __asm__ volatile("svc 1"::"r"(r2):"memory");
#endif
 __builtin_unreachable();
}
C
"$cc" -nostdlib -no-pie -fno-stack-protector -Wl,--dynamic-linker,"$loader" -Wl,-rpath,/binwake-fixture -o "$tmp/app" "$tmp/main.c" -L"$tmp/good" -lfixture
ld="$(find "/usr/$triplet/lib" -name "$(basename "$loader")" -print -quit)"
[[ -f "$ld" ]]
python3 - "$base" "$tmp" "$arch" "$loader" "$ld" <<'PY'
import pathlib,runpy,sys
base,root,arch,loader,ld=sys.argv[1:];root=pathlib.Path(root)
layout=runpy.run_path(str(pathlib.Path(base)/"scripts/benchmark-contract.py"))["layout"]
for variant in ("good","bad","symbol","missing"):
 files=[("app",(root/"app").read_bytes(),0o755),(loader.lstrip("/"),pathlib.Path(ld).read_bytes(),0o755)]
 if variant!="missing": files.append(("binwake-fixture/libfixture.so",(root/variant/"libfixture.so").read_bytes(),0o644))
 layout(root/(variant+"-oci"),arch,files)
PY
for variant in good bad symbol missing; do
 set +e
 "$bin" check --abi --platform "linux/$arch" --format json --layout "$tmp/$variant-oci" > "$tmp/$variant.json"
 scan=$?
 "$emulator" -E "LD_LIBRARY_PATH=$tmp/$variant" -L "/usr/$triplet" "$tmp/app" > "$tmp/$variant.runtime" 2>&1
 runtime=$?
 set -e
 echo "$arch $variant static=$scan emulated=$runtime"
 if [[ "$variant" == good ]]; then [[ "$scan" == 0 && "$runtime" == 0 ]] || { cat "$tmp/$variant.json" "$tmp/$variant.runtime";exit 1; }
 else [[ "$scan" == 1 && "$runtime" != 0 ]] || { cat "$tmp/$variant.json" "$tmp/$variant.runtime";exit 1; };fi
done
