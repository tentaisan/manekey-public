# OpenPGP PIN setup

The tools register the first User PIN (PW1) and Admin PIN (PW3) on an
empty OpenPGP Card using ManeKey's USB management interface. The firmware
must support OpenPGP provisioning and physical confirmation. The current
tools select one connected device with USB VID:PID `cafe:4014`.

## Run a tool

On Debian, install `python3-usb` for Python, or `libusb-1.0-0-dev` and
`pkg-config` for Rust. Run either command from the repository root.

```sh
python3 tools/openpgp-setup/openpgp_setup.py --initialize
cargo run --locked --release --target host-tuple \
  --manifest-path tools/openpgp-setup/Cargo.toml --target-dir target/openpgp-setup -- --initialize
```

Enter distinct PINs at the terminal. PW1 takes 6–127 bytes and PW3 takes
8–127 bytes. The tools encode them as UTF-8. When prompted, confirm on
the device using its physical confirmation control. After setup completes,
run `gpg --card-status`.
Run either tool without `--initialize` to read the current request state.

## ManeKey USB commands

These vendor-specific requests use device control endpoint 0 and
`wIndex = 0`.

| Operation | `bmRequestType` | `bRequest` | `wValue` | Data |
| --- | --- | --- | --- | --- |
| Queue initial PIN registration | `0x40` | `0x50` | `0x0201` | One byte for each PIN length, then PW1 bytes followed by PW3 bytes. |
| Read OpenPGP setup status | `0xC0` | `0x51` | `0x0002` | Two response bytes, `[1, status]`. |

A successful OUT transfer queues the request. Poll for status `2` before
confirming on the device. Status values are `0` idle, `1` queued, `2` awaiting
physical confirmation, `3` success, `4` denied and `5` failed.
