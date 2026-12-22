# CH32V305FBP6

Experimental USB HID and CCID firmware for the CH32V305FBP6. It provides
FIDO ES256, ECC PIV and OpenPGP Card with a low-active physical confirmation
input on PB12.

## Build

Install Rust 1.98.1 and the `riscv32imc-unknown-none-elf` target. Run from
this directory:

```sh
cargo build --release --locked --target riscv32imc-unknown-none-elf \
  --bin ch32v305_usb_3ap --features usb-3ap-es256
```

Add `usb-3ap-task` for the cooperative Task profile. Build the paired
PMP image with `bash build-pmp.sh` and LLVM objcopy.

The ELF in `target/riscv32imc-unknown-none-elf/release/` uses separate
application windows. Preserve the configuration and media regions when
programming. Use the layout for this exact board and profile, with test
credentials.

For blank FIDO storage, build the separate `ch32v305_usb_fido` image with
`usb-fido,card-media-layout,fido-setup`. Provision PIV and OpenPGP Card
using `ch32v305_usb_card` with `card-pair-setup` and PB12 confirmation.
Use the ordinary 3AP image after provisioning.
