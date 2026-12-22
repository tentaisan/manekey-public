# ManeKey

ManeKey is an experimental Rust authentication and cryptography foundation.
Its applications are FIDO, PIV and OpenPGP Card. A shared protocol implementation is composed with
platform-specific transports, cryptographic providers, storage and security boundaries.

ManeKey is an experimental implementation for learning about and evaluating
authentication, cryptography, and isolation mechanisms, including their
limitations and failure modes. It does not guarantee security and is not
intended to protect production credentials. It is not a certified authenticator.
Available features depend on the selected board, backend and memory layout.
Long-duration, high-load and power-loss qualification is not implied.

## Security boundaries

Transport-facing frontends handle communication; trusted services handle
authentication state, key operations, cryptography and persistent storage.
The selected port determines how these roles are connected and protected.

Direct calls, separate tasks and separate cores are composition models, not
memory-protection guarantees. Selected ports also provide experimental
MPU, PMP or TrustZone configurations. Their transport support and protection
scope differ; consult the port README.

A CPU memory boundary does not automatically isolate DMA, interrupts, radio
controllers or other peripherals. Presence checks and key-storage policies
remain separate requirements. These implementations are for evaluation, not
a claim of complete system isolation.

## Layout

- [src](src/README.md): shared protocol, transport, frontend and boundary code.
- `crates/`: reusable boundary, interconnect, peripheral and cryptographic components.
- `ports/`: board integration, hardware access and firmware memory layouts.
- [OpenPGP PIN setup](tools/openpgp-setup/README.md) covers ManeKey's USB
  management commands and the Python and Rust host tools.

## Implementations

| Port | Target |
| --- | --- |
| [RP](ports/rp/README.md) | Pico, Pico W, Pico 2 and Pico 2 W |
| [ESP32](ports/esp32/README.md) | WROOM-32E and NodeMCU-32S |
| [ESP32-C2](ports/esp32c2/README.md) | ESP8684 |
| [ESP32-C3](ports/esp32c3/README.md) | XIAO ESP32-C3 |
| [ESP32-C5](ports/esp32c5/README.md) | ESP32-C5 |
| [ESP32-C6](ports/esp32c6/README.md) | XIAO ESP32-C6 |
| [ESP32-H2](ports/esp32h2/README.md) | ESP32-H2 |
| [ESP32-S2](ports/esp32s2/README.md) | ESP32-S2 |
| [ESP32-S3](ports/esp32s3/README.md) | ESP32-S3 |
| [nRF52840](ports/nrf52840/README.md) | XIAO nRF52840 |
| [nRF52832](ports/nrf52832/README.md) | HY0020 |
| [nRF54L15](ports/nrf54l15/README.md) | XIAO nRF54L15 |
| [RA4M1](ports/ra4m1/README.md) | XIAO RA4M1 and Arduino Nano R4 |
| [STM32F411](ports/stm32f411/README.md) | NUCLEO-F411RE |
| [STM32U575](ports/stm32u575/README.md) | NUCLEO-U575ZI-Q |
| [STM32F103](ports/stm32f103/README.md) | Blue Pill |
| [CH32V203](ports/ch32v203/README.md) | CH32V203 |
| [CH32V305](ports/ch32v305/README.md) | CH32V305 |
| [CH32X035](ports/ch32x035/README.md) | CH32X035 |
| [CH582M](ports/ch582m/README.md) | CH582M |
| [SAMD21](ports/samd21/README.md) | SAMD21 |
| [MCXN947](ports/mcxn947/README.md) | FRDM-MCXN947 |
| [MG24](ports/mg24/README.md) | XIAO MG24 |
| [Linux UHID](ports/linux-uhid/README.md) | Linux |
| [WASM](ports/wasm/README.md) | WebAssembly |

`ports/esp-common`, `ports/stm32-common`, `ports/rp2040` and `ports/rp2350`
provide shared integration or linker inputs; they are not standalone products.

## GitHub builds

The product workflow checks selected ordinary and boundary configurations.
Build-only jobs cover RA4M1 (XIAO/Nano R4), STM32F411/U575, CH32V203,
nRF52840/nRF54L15, RP wireless boards and the ESP32/C3/C5/C6/S2/S3 ports.
Three-application image checks cover Pico 2 and Pico 2 W on Arm and RISC-V,
plus RP2350 Zero with 2 MiB flash.
Selected MPU/PMP variants are included; this is not an exhaustive feature matrix.
Distributed binary packages are limited to non-wireless Pico and Pico 2 Arm.
Other product sources and their build checks remain available; their binaries
are not uploaded or attached to Releases.
Uploads require explicit distribution approval; version tags create Draft
Releases for manual review rather than publishing automatically.
See [RP trial images](ports/rp/README.md#github-builds-and-trial-images) and the
host port READMEs for usage and limitations.

## Licensing

The common foundation uses Apache-2.0. Port integration and packages that
declare AGPL-3.0-only use the included AGPL license. See the applicable Cargo
manifests, license files and notices.
Third-party code retains its own terms. The Nordic linking exception is limited
to its specified materials. Source availability does not grant unrestricted
redistribution of vendor firmware or generated binaries.
