#!/usr/bin/env bash
set -euo pipefail

if (( $# != 1 )); then
    echo "Usage: MANEKEY_CH582_SDK_LIB=/path/libISP583.a $0 output-directory" >&2
    echo "To include USB+BLE, also set MANEKEY_CH582_BLE_SDK and MANEKEY_CH582_BLE_CC." >&2
    exit 2
fi
output=$(realpath -m -- "$1")
cd -- "$(dirname -- "$0")"
export MANEKEY_CH582_SDK_LIB
MANEKEY_CH582_SDK_LIB=$(realpath -- "${MANEKEY_CH582_SDK_LIB:?supply the pinned WCH archive}")
expected=3aca22e7ea24d6011de90e5a865922834d2c5bb664734fa66536cf52acea6285
printf '%s  %s\n' "$expected" "$MANEKEY_CH582_SDK_LIB" | sha256sum --check --status

target=riscv32imc-unknown-none-elf
build_dir="$output/target"
mkdir -p -- "$output"
build() {
    local name=$1 profile=$2
    shift 2
    RUSTFLAGS='' cargo build --locked --profile "$profile" --target "$target" --target-dir "$build_dir" "$@"
    cp -- "$build_dir/$target/$profile/manekey-ch582m" "$output/$name.elf"
    llvm-objcopy -O binary "$output/$name.elf" "$output/$name.bin"
    llvm-size --format=sysv "$output/$name.elf"
    sha256sum -- "$output/$name.bin"
}

build ch582m-usb-3ap-direct release
build ch582m-usb-3ap-setup release --features card-setup

if [[ -n ${MANEKEY_CH582_BLE_SDK:-} || -n ${MANEKEY_CH582_BLE_CC:-} ]]; then
    : "${MANEKEY_CH582_BLE_SDK:?supply the pinned WCH EVT/EXAM directory}"
    : "${MANEKEY_CH582_BLE_CC:?supply a RISC-V bare-metal GCC}"
    build ch582m-usb-ble-3ap-direct usb-ble --features ble
    build ch582m-usb-ble-3ap-task usb-ble --features task

    if [[ ${MANEKEY_CH582_BUILD_PMP_CANDIDATE:-0} == 1 ]]; then
        RUSTFLAGS='' cargo build --locked --profile usb-ble --target "$target" \
            --target-dir "$build_dir" --no-default-features --features pmp-user --bin ch582m-pmp-user
        user_image="$output/ch582m-usb-ble-3ap-pmp-user.bin"
        llvm-objcopy -O binary "$build_dir/$target/usb-ble/ch582m-pmp-user" "$user_image"
        MANEKEY_CH582_PMP_USER_BIN="$user_image" \
            build ch582m-usb-ble-3ap-pmp-candidate usb-ble --features pmp --bin manekey-ch582m
    fi
fi
