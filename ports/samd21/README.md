# XIAO SAMD21

Experimental USB HID and CCID firmware for the XIAO SAMD21. The ECC
configuration includes FIDO, PIV and OpenPGP Card in a Direct or cooperative
Task runtime. The board uses ADC-derived entropy and a low-active button on D2
for physical confirmation.

## Build

Install Rust 1.98.1 and the `thumbv6m-none-eabi` target. From this directory:

```sh
RUSTFLAGS='-C link-arg=--nmagic -C link-arg=-Tlink.x -C link-arg=-Tqualified-layout.x' \
  cargo build --release --locked --target thumbv6m-none-eabi \
  --bin samd21_usb_3ap --features adc-3ap
```

Use `adc-3ap-task` for the Task runtime and `adc-3ap-setup` for the separate
physical provisioning image. The ELF is under
`target/thumbv6m-none-eabi/release/`. Use the board's compatible application
layout and preserve the bootloader and media. ADC entropy is experimental.
Use disposable test credentials.
