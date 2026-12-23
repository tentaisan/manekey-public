# ESP32-H2

This port targets the ESP32-H2 DevKitM-1, chip revision 1.2 or later.
Direct and Task configurations provide BLE FIDO and PIV/OpenPGP Card over
the internal UART. Physical confirmation uses BOOT on GPIO9.

## Build

Install the Espressif Rust toolchain named `esp`. From this directory:

```sh
RUSTFLAGS='-C link-arg=--nmagic' CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
  cargo +esp build --release --locked --target riscv32imac-unknown-none-elf \
  --no-default-features --bin esp32h2_ble_internal_uart_fido \
  --features h2-ap-hw-ecc,ble-bonded-only
```

For Task, use `ble-dual-task` in place of `ble-bonded-only`.
For the experimental UART PMP profile, set `ESP_HAL_CONFIG_ENABLE_PMP=false`
and select `--bin esp32h2_pmp_three_app --features h2-pmp-three-app-ml-dsa`.
For physical provisioning, select `--bin esp32h2_3ap_setup --features h2-setup,log-none`.

The ELF is under `target/riscv32imac-unknown-none-elf/release/`.
Use `partitions-3ap-candidate.csv` for 3AP or `partitions-managed.csv`
for managed FIDO. Use test credentials.
