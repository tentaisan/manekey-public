# XIAO MG24

The experimental profiles use BLE for FIDO and UART for PIV and OpenPGP
Card. D2 provides physical confirmation. Use test credentials.

Use Rust 1.98.1 with `thumbv8m.main-none-eabihf`, Python 3.11 or later,
`patch`, and the Arm GNU toolchain with Newlib. Obtain Gecko SDK
[v4.4.5, bff5d377](https://github.com/SiliconLabs/gecko_sdk/tree/bff5d377bd6f08bb1da54a1c91647da595b02f25)
with its library archives and the
[XIAO MG24 board headers](https://github.com/SiliconLabsSoftware/arduino/tree/b28b3390480ffe4e7b85535794ee6df12edc9265/variants/xiao_mg24/ble_arduino/include) separately.

```sh
python3 build.py direct --sdk GECKO_SDK --board-include XIAO_INCLUDE \
  --out mg24-direct-build
```

Choose `task` for the Task profile or `setup` for physical provisioning.
The build writes an offline ELF under
`OUT/target/thumbv8m.main-none-eabihf/release/`. If your SDK archives
are in a separate directory, pass `--archives SDK_ARCHIVES`. The SDK
files are subject to their [vendor terms](https://github.com/SiliconLabs/gecko_sdk/blob/bff5d377bd6f08bb1da54a1c91647da595b02f25/License.txt).

TrustZone sources cover the Secure service and Non-secure frontend.
Reproducing the hardware-tested TrustZone firmware requires separately
supplied modified Gecko SDK objects and vector metadata generated from
the linked Non-secure image. The Secure and Non-secure Rust sources were
type-checked.
