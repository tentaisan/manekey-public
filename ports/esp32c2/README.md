# ESP8684 / ESP32-C2

This port provides individual managed FIDO, PIV and OpenPGP Card profiles for
the ESP8684. The PIV and OpenPGP profiles run over the internal UART in
Direct or cooperative Task mode. Use physical confirmation during setup.

## Build

Install the Espressif Rust toolchain named `esp`. From this directory, build
the PIV Direct profile with hardware-assisted P-256 and PIN hashing:

```sh
RUSTFLAGS='-C link-arg=--nmagic' CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
  cargo +esp build --release --locked --target riscv32imc-unknown-none-elf \
  --no-default-features --bin esp8684_uart_card \
  --features ap-single-uart,ap-single-piv,ap-single-hw-ecc,ap-single-hw-sha,log-uart
```

Select `ap-single-openpgp` in place of `ap-single-piv` for OpenPGP. Add
`ap-single-task` for cooperative Task mode. The ELF is under
`target/riscv32imc-unknown-none-elf/release/`. Use
`partitions-managed.csv` for managed FIDO or `partitions-3ap-candidate.csv`
for the separate PIV and OpenPGP media.

For first-time card provisioning over a trusted local UART, build
`esp8684_3ap_setup` with `c2-setup,log-none` and use BOOT (GPIO9) for
physical confirmation. Use the selected individual PIV or OpenPGP Card
image after provisioning.
