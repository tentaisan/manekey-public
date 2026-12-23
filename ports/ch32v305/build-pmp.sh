#!/usr/bin/env bash
# Build the experimental 3AP PMP image without accessing the target.
set -euo pipefail

[[ "${PROFILE:-release}" == release ]] || {
    printf '%s\n' 'CH32V305 PMP requires a release build.' >&2
    exit 2
}

# Resolve a caller-supplied path before changing the Cargo work directory.
if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
    mkdir -p "$CARGO_TARGET_DIR"
    CARGO_TARGET_DIR="$(cd "$CARGO_TARGET_DIR" && pwd)"
fi
cd "$(dirname "${BASH_SOURCE[0]}")"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
target="$CARGO_TARGET_DIR/riscv32imc-unknown-none-elf/release"

cargo build --release --locked --bin ch32v305_pmp_user --features pmp-user-image
user_binary="$(mktemp "$target/pmp-user.XXXXXX")"
trap 'rm -f "$user_binary"' EXIT
"${LLVM_OBJCOPY:-llvm-objcopy}" -O binary "$target/ch32v305_pmp_user" "$user_binary"
# Use a stable path and avoid changing timestamps on an equivalent rebuild.
if ! cmp -s "$user_binary" "$target/ch32v305_pmp_user.bin"; then
    mv "$user_binary" "$target/ch32v305_pmp_user.bin"
fi
MANEKEY_CH32V305_USER_BIN="$target/ch32v305_pmp_user.bin" \
    cargo build --release --locked --bin ch32v305_usb_3ap --features usb-3ap-pmp
