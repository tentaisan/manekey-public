# FRDM-MCXN947

The USB profile combines FIDO HID with PIV and OpenPGP Card over CCID.
Physical confirmation uses SW2. FIDO supports ES256 and experimental
ML-DSA-44. The card profiles use ECC.

Prepare an [MCUXpresso SDK west workspace](https://github.com/nxp-mcuxpresso/mcuxsdk-manifests/tree/56f645e06bbc360920da66e964a4c449d0d2c390)
using the pinned manifest. Install west, CMake, Ninja, Arm GNU 14.2.1 and
Rust 1.98.1 with `thumbv8m.main-none-eabihf`. The dual-core profile also
requires `thumbv8m.main-none-eabi`. The Task profile uses the SDK FreeRTOS modules.

```sh
ARMGCC_DIR=/path/to/arm-gnu-toolchain \
  bash build.sh physical /path/to/sdk-workspace /path/to/output
```

Use `task-physical`, `dual-core-physical` or `trustzone-candidate-physical`
for the other profiles. ELF and BIN files appear under the output directory's
`sdk/` subdirectory. The SDK is a separate build input. TrustZone is experimental.
