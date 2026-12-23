#!/usr/bin/env bash
# Build only. Use the approved, verified SWD procedure to install.
set -euo pipefail

if [[ $# != 3 ]]; then
    echo "Usage: $0 <physical|task-physical|dual-core-physical|trustzone-candidate-physical> <MCUX west workspace> <output directory>" >&2
    exit 2
fi

port=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
workspace=$(cd -- "$2" && pwd)
mkdir -p -- "$3"
output=$(cd -- "$3" && pwd)
target=thumbv8m.main-none-eabihf
features=firmware,ml-dsa
task=OFF
dual_core=OFF
trustzone=OFF
secondary_options=()
case $1 in
    physical) ;;
    task-physical) task=ON; features=task,ml-dsa ;;
    dual-core-physical) dual_core=ON; features=dual-core,ml-dsa; worker=usb-worker-image ;;
    trustzone-candidate-physical) trustzone=ON; features=trustzone,ml-dsa; worker=nonsecure-usb ;;
    *) echo "Unknown MCXN947 preset: $1" >&2; exit 2 ;;
esac

cd "$port/../.."
export CARGO_TARGET_DIR="$output/cargo"
if [[ $dual_core == ON || $trustzone == ON ]]; then
    worker_target=thumbv8m.main-none-eabi
    worker_core=cm33_core1
    if [[ $trustzone == ON ]]; then
        worker_target=$target
        worker_core=cm33_core0
    fi
    worker_cargo="$output/cargo-worker"
    CARGO_TARGET_DIR="$worker_cargo" \
        cargo rustc --locked -p manekey-mcxn947 --release --target "$worker_target" \
        --features "$worker" --crate-type staticlib
    worker_image="$output/sdk-usb-worker/manekey_mcxn947_$worker_core.bin"
    (
        cd "$workspace"
        west build -b frdmmcxn947 --config release \
            --cmake-opt="-Dcore_id=$worker_core" \
            --cmake-opt=-DMANEKEY_USB_WORKER_IMAGE=ON \
            --cmake-opt="-DMANEKEY_NONSECURE_USB=$trustzone" \
            --cmake-opt="-DMANEKEY_RUST_ARCHIVE=$worker_cargo/$worker_target/release/libmanekey_mcxn947.a" \
            "$port/sdk" -d "$output/sdk-usb-worker"
    )
    secondary_options=(--cmake-opt="-DMANEKEY_CPU1_IMAGE=$worker_image")
fi
cargo rustc --locked -p manekey-mcxn947 --release --target "$target" \
    --features "$features" --crate-type staticlib

cd "$workspace"
west build -b frdmmcxn947 --config release \
    --cmake-opt=-Dcore_id=cm33_core0 \
    --cmake-opt="-DMANEKEY_TASK=$task" \
    --cmake-opt="-DMANEKEY_DUAL_CORE=$dual_core" \
    --cmake-opt="-DMANEKEY_TRUSTZONE=$trustzone" \
    "${secondary_options[@]}" \
    --cmake-opt="-DMANEKEY_RUST_ARCHIVE=$CARGO_TARGET_DIR/$target/release/libmanekey_mcxn947.a" \
    "$port/sdk" -d "$output/sdk"
