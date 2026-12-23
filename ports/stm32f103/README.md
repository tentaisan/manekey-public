# STM32F103 Blue Pill

Separate USB profiles provide FIDO, PIV or OpenPGP Card on STM32F103C8.
Direct and Task use physical confirmation. The experimental FIDO MPU build
uses a separate frontend. Use test credentials and match the media to the image.

Install Rust 1.98.1 with `thumbv7m-none-eabi` and Arm GNU tools. Obtain the
[p256-m source](https://github.com/mpg/p256-m/tree/01dc850f1dacecfcf2ee462600f2a414857b35ac) that matches the two SHA-256
checks in `build-direct.sh`.

```sh
bash build-direct.sh /path/to/p256-m /path/to/output
```

Pass `task` or `mpu` as the third argument to select a boundary. The
script writes ELF and BIN images to the output directory.
