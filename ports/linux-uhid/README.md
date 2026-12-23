# Linux UHID

A Linux userspace implementation. The kernel UHID interface exposes FIDO.
A local vpcd connection provides APDU access to FIDO, PIV and OpenPGP Card.
The two FIDO transports share one credential store and confirmation flow.

## Build and run

Install Rust 1.98.1, pkg-config and the OpenSSL development headers. Run from
this directory:

```sh
cargo build --release --locked --target x86_64-unknown-linux-gnu \
  --features composite,openpgp --bins
```

Binaries are under `target/x86_64-unknown-linux-gnu/release/`. For FIDO only,
run `uhid-fido STORAGE_DIRECTORY [UHID_PATH]`. The default UHID endpoint is
`/dev/uhid`. For all three applications, initialize separate PIV and OpenPGP
stores using `piv-ccid init` and `openpgp-card init`, then run:

```sh
openpgp-card serve-vpcd-composite-uhid \
  PRIVATE_OPENPGP_DIR PRIVATE_PIV_DIR PRIVATE_FIDO_DIR 127.0.0.1:35963 /dev/uhid
```

Run a trusted vpcd peer on loopback and grant the process access to
`/dev/uhid`. The terminal accepts `confirm ID` and `cancel ID`. Protect the
directories with owner-only permissions and reopen the same stores after restart.
The Linux host controls key storage and presence. Use test credentials.
