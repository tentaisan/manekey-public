# CH32X035

USB profiles provide individual FIDO, PIV and OpenPGP Card applications.
FIDO uses ATECC-supplied entropy and a low-active confirmation input on PA0.
Use test credentials and preserve the media for the selected profile.

Install Rust 1.98.1 with `riscv32imc-unknown-none-elf` and `rust-src`. From
this directory, build the compact FIDO Direct profile with:

```sh
bash scripts/build.sh
```

For card firmware, install Clang 19 and set `MANEKEY_X035_COMPACT_SOURCE`
to a directory containing these fixed external inputs.

- [p256-m source](https://github.com/mpg/p256-m/tree/01dc850f1dacecfcf2ee462600f2a414857b35ac)
  provides `p256-m.c` and `p256-m.h`.
- [GCC 14.2.0 RISC-V sources](https://github.com/gcc-mirror/gcc/tree/releases/gcc-14.2.0/libgcc/config/riscv)
  provide `riscv-asm.h` and `save-restore.S`. Name the latter
  `gcc-save-restore.S` in the input directory.

```sh
BIN=ch32x035_usb_card NO_DEFAULT_FEATURES=1 \
  FEATURES=card-piv,card-compact,page-512,manekey/piv-no-certificate-import \
  bash scripts/build.sh
bash scripts/build_pmp.sh fido
```

Use `piv` or `openpgp` with the PMP helper for the card profiles. It
requires LLVM objcopy 19. Outputs are in `target/riscv32imc-unknown-none-elf/release/`.
