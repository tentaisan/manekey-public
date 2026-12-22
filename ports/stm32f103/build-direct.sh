#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ] || [[ ${3:-} != "" && ${3:-} != task && ${3:-} != mpu ]]; then
    printf 'Usage: bash %s P256_M_SOURCE_DIR OUTPUT_DIR [task|mpu]\n' "$0" >&2
    exit 2
fi
port=$(cd -- "$(dirname -- "$0")" && pwd)
source_dir=$(realpath -- "$1")
mkdir -p -- "$2"
output_dir=$(realpath -- "$2")
compiler=${MANEKEY_F103_CC:-arm-none-eabi-gcc}
objcopy=${MANEKEY_F103_OBJCOPY:-arm-none-eabi-objcopy}

(
    cd -- "$source_dir"
    sha256sum -c --strict <<'EOF'
e99b50164a8bbf8b12049c302072d91319f7db6f2bb3178061043b8f10f6d877  p256-m.c
0b538ee9beb9d9b86cbe9d4954626f4a7bd45e7aa551c8167de6f68193567cab  p256-m.h
EOF
)

"$compiler" -mcpu=cortex-m3 -mthumb -Os -ffreestanding -ffunction-sections \
    -fdata-sections -I "$source_dir" -c "$port/../ch32x035/crypto/compact_p256.c" \
    -o "$output_dir/p256-m-arm.o"

variants=(fido piv openpgp setup)
boundary=
flags=(-C link-arg=--nmagic -C link-arg=-Tlink.x -C no-vectorize-loops -Z location-detail=none
       -Z fmt-debug=none -C link-arg=--icf=all)
case "${3:-}" in
    task) variants=(fido piv openpgp); boundary=task ;;
    mpu) variants=(fido); boundary=mpu ;;
esac
if [[ -n "$boundary" ]]; then flags+=(--cfg 'sha2_backend_soft="compact"'); fi
# flip-link places the privileged stack below .data; MPU reserves a fixed
# user window immediately above the ordinary cortex-m-rt RAM region.
if [[ "$boundary" == mpu ]]; then
    flags+=(-C linker=rust-lld -C "link-arg=-T$port/memory-mpu.x")
fi
printf -v encoded_flags '%s\037' "${flags[@]}"
export CARGO_ENCODED_RUSTFLAGS=${encoded_flags%$'\037'}
export RUSTC_BOOTSTRAP=1
images=()
for variant in "${variants[@]}"; do
    bin=stm32f103_usb_direct
    case "$variant" in setup) bin=stm32f103_usb_setup;; esac
    if [[ "$boundary" == mpu ]]; then bin=stm32f103_usb_mpu; fi
    prefix="$output_dir/stm32f103-$variant${boundary:+-$boundary}"
    cargo rustc --locked --manifest-path "$port/Cargo.toml" --bin "$bin" \
        --features "$variant,compact-card${boundary:+,$boundary}" --target thumbv7m-none-eabi --release \
        --target-dir "$output_dir/build" -- -C "link-arg=$output_dir/p256-m-arm.o"
    cp -- "$output_dir/build/thumbv7m-none-eabi/release/$bin" "$prefix.elf"
    "$objcopy" -O binary "$prefix.elf" "$prefix.bin"
    images+=("$prefix.bin")
done
sha256sum "${images[@]}"
