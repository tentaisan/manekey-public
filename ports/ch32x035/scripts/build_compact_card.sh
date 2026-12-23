#!/usr/bin/env bash
set -euo pipefail
source_dir=${MANEKEY_X035_COMPACT_SOURCE:?set this to the verified compact card source directory}
source_dir=$(realpath "$source_dir")
compiler=${MANEKEY_X035_CLANG:-clang-19}
(
    cd "$source_dir"
    sha256sum -c --strict <<'EOF'
e99b50164a8bbf8b12049c302072d91319f7db6f2bb3178061043b8f10f6d877  p256-m.c
0b538ee9beb9d9b86cbe9d4954626f4a7bd45e7aa551c8167de6f68193567cab  p256-m.h
fdd73cdf24e90e174784b3f3a0f7d2059cf37c8d811386d552368a9eca336d97  gcc-save-restore.S
da71828ef8cdb4d8917a1ddf13b5fbf1ad7f15b6da5d30c09322d95062b6f9a7  riscv-asm.h
EOF
)

objects=$(mktemp -d)
trap 'rm -f "$objects/p256.o" "$objects/registers.o" "$objects/registers.S"; rmdir "$objects"' EXIT
flags=(--target=riscv32-unknown-none-elf -march=rv32imc -mabi=ilp32 -Oz -ffreestanding
       -ffunction-sections -fdata-sections -I "$source_dir")
"$compiler" "${flags[@]}" -c crypto/compact_p256.c -o "$objects/p256.o"
"$compiler" "${flags[@]}" -c "$source_dir/gcc-save-restore.S" -o "$objects/registers.o"

# The Flash programmer uses the outlined prologue before its first idle check
# and the epilogue after the final wait or an idle error. Both card images
# need a linked-code audit of this boundary before use on hardware.
export RUSTC_BOOTSTRAP=1
export RUSTFLAGS+=' -Z location-detail=none -Z fmt-debug=none -C target-feature=+relax,+save-restore -C link-arg=--icf=all'
cargo rustc "$@" -- -C "link-arg=$objects/p256.o" -C "link-arg=$objects/registers.o"
