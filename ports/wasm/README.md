# WebAssembly

One browser-hosted WASM instance provides FIDO CTAP2, PIV and OpenPGP Card
with separate stores. FIDO supports ES256, Ed25519 and ML-DSA-44/65/87.
The card applications support elliptic-curve operations.

## Build and run

From this directory:

```sh
rustup target add wasm32-unknown-unknown --toolchain 1.98.1
cargo build --release --locked --target wasm32-unknown-unknown
```

Serve `target/wasm32-unknown-unknown/release/manekey_wasm.wasm` and
`src/browser.mjs` from a trusted HTTPS origin or localhost. Use
`createManeKey` with a stable namespace and an `onPresence` callback.
Send CTAP2 requests with `submit` and card APDUs with `transmitApdu`.
Initialize empty card stores using `beginPivSetup` or `beginOpenPgpSetup`,
then confirm and call `finishCardSetup`. Call `close` to release the store.

The browser and hosting origin control entropy, storage and confirmation.
Keys are accessible to the host. Use test credentials.
