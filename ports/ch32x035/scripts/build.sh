#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
unset CARGO_ENCODED_RUSTFLAGS
export RUSTFLAGS='-C link-arg=--nmagic --cfg sha2_backend_soft="compact"'
if [[ -z ${BIN:-} ]]; then
    BIN=ch32x035_usb_fido
    FEATURES=${FEATURES:-usb-fido,fido-limited,fido-current-storage,page-512}
    NO_DEFAULT_FEATURES=${NO_DEFAULT_FEATURES:-1}
fi
args=(--release --locked --target riscv32imc-unknown-none-elf --bin "$BIN")
if [[ "${BIN:-}" == ch32x035_usb_card ]]; then
    RUSTFLAGS+=' --cfg aes_backend_soft="compact"'
fi
if [[ "${NO_DEFAULT_FEATURES:-0}" == 1 ]]; then
    args+=(--no-default-features)
fi
if [[ -n "${FEATURES:-}" ]]; then
    args+=(--features "$FEATURES")
fi
if [[ ",${FEATURES:-}," == *,fido-task,* || ",${FEATURES:-}," == *,card-task,* ||
      ",${FEATURES:-}," == *,fido-pmp,* || ",${FEATURES:-}," == *,card-pmp,* ||
      ( ",${FEATURES:-}," == *,card-openpgp,* && ",${FEATURES:-}," == *,card-compact,* ) ]]; then
    # Keep core/alloc within the app budget for the boundary builds and compact OpenPGP.
    export RUSTC_BOOTSTRAP=1
    args+=(-Z build-std=core,alloc)
fi
if [[ ",${FEATURES:-}," == *,card-compact,* || ",${FEATURES:-}," == *,card-task,* ||
      ",${FEATURES:-}," == *,card-pmp,* ]]; then
    exec bash scripts/build_compact_card.sh "${args[@]}"
fi
if [[ ",${FEATURES:-}," == *,fido-card-media,* || ",${FEATURES:-}," == *,fido-task,* ||
      ",${FEATURES:-}," == *,fido-pmp,* ]]; then
    # Keep the Flash programmer self-contained in SRAM during a write.
    export RUSTC_BOOTSTRAP=1
    RUSTFLAGS+=' -Z location-detail=none -Z fmt-debug=none -C target-feature=+relax -C link-arg=--icf=all'
fi
cargo build "${args[@]}"
