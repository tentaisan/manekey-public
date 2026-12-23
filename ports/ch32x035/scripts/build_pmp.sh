#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
export NO_DEFAULT_FEATURES=1
export CARGO_TARGET_DIR="$(realpath -m "${CARGO_TARGET_DIR:-$PWD/target}")"
target="$CARGO_TARGET_DIR/riscv32imc-unknown-none-elf/release"
owner=${1:-${MANEKEY_X035_PMP_AP:?select fido, piv or openpgp}}
user_link_flags=''
user_suffix=''
case "$owner" in
    fido)
        user=hid
        bin=ch32x035_usb_fido
        features=fido-pmp
        ;;
    piv|openpgp)
        user=ccid
        bin=ch32x035_usb_card
        features="card-$owner,card-pmp,page-512"
        if [[ "$owner" == piv ]]; then
            features+=,manekey/piv-no-certificate-import
        else
            user_suffix=-openpgp
            user_link_flags=' -C link-arg=--defsym=__manekey_pmp_openpgp=1'
        fi
        ;;
    *) exit 2 ;;
esac
(
    unset CARGO_ENCODED_RUSTFLAGS
    export RUSTC_BOOTSTRAP=1
    export RUSTFLAGS="-C link-arg=--nmagic -Z location-detail=none -Z fmt-debug=none -C target-feature=+relax -C link-arg=--icf=all$user_link_flags"
    cargo build --release --locked -Z build-std=core,alloc \
        --target riscv32imc-unknown-none-elf --no-default-features \
        --bin ch32x035_pmp_user --features "pmp-user-$user"
)
tmp=$(mktemp "$target/x035-pmp-user.XXXXXX")
trap 'rm -f "$tmp"' EXIT
"${LLVM_OBJCOPY:-llvm-objcopy-19}" -O binary "$target/ch32x035_pmp_user" "$tmp"
user_bin="$target/ch32x035-pmp-user-$user$user_suffix.bin"
if ! cmp -s "$tmp" "$user_bin"; then
    mv "$tmp" "$user_bin"
fi
MANEKEY_X035_PMP_USER_BIN="$user_bin" BIN="$bin" FEATURES="$features" bash scripts/build.sh
