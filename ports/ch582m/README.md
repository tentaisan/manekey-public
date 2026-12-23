# CH582M

CH582M USB HID and CCID provide FIDO, PIV and OpenPGP Card. The
USB and BLE profiles add FIDO over BLE. Task and PMP profiles are
experimental, with hardware regression coverage pending for the current implementation.

Install Rust 1.98.1 with `riscv32imc-unknown-none-elf` and LLVM tools.
Supply `libISP583.a` from the fixed [WCH SDK revision](https://github.com/openwch/ch583/tree/bd508ad7ceed48377619837051412a651952857f)
through `MANEKEY_CH582_SDK_LIB`. For BLE, set `MANEKEY_CH582_BLE_SDK` to
that checkout's `EVT/EXAM` directory and set `MANEKEY_CH582_BLE_CC` to a
RISC-V bare-metal GCC.

```sh
bash build.sh /path/to/output
```

Set `MANEKEY_CH582_BUILD_PMP_CANDIDATE=1` to build the paired PMP
images. The output directory receives ELF and BIN files. Use the
BOOT button for physical confirmation and use test credentials.
