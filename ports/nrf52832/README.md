# HY0020 nRF52832

HY0020 supports FIDO over BLE and selected PIV and OpenPGP Card profiles
over UART. The limited BLE profiles use physical confirmation on P0.04
and depend on the separately installed Nordic S132 SoftDevice 7.0.1.
Use Rust 1.98.1 and the `thumbv7em-none-eabihf` target.

```sh
cargo build --release --locked --no-default-features --bin hy0020_ble_fido \
  --features ble-piv-only-physical-candidate
```

The ELF is under `target/thumbv7em-none-eabihf/release/`. Set the
application and SoftDevice versions to match the selected memory map.
Use test credentials. The S132 controller has separate Nordic terms.

UART 3AP uses `hy0020_composite_uart` with `composite-uart-candidate`.
Physical provisioning uses `hy0020_composite_setup` with
`composite-setup-candidate`. Enable `direct-critical-section` for
either of these standalone builds.
