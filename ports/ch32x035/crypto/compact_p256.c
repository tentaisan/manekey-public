/* SPDX-License-Identifier: Apache-2.0 */
/* Pinned p256-m source is verified by the build script before compilation. */
#include "p256-m.c"

int manekey_compact_p256_public(const uint8_t key[32], uint8_t out[65])
{
    uint32_t scalar[8], x[8], y[8];
    int status = scalar_from_bytes(scalar, key);
    if (status == 0) {
        scalar_mult(x, y, p256_gx, p256_gy, scalar);
        out[0] = 4;
        point_to_bytes(out + 1, x, y);
    } else {
        zeroize(out, 65);
    }
    zeroize(scalar, sizeof scalar);
    return status;
}

int manekey_compact_p256_ecdh(const uint8_t key[32], const uint8_t point[65],
                            uint8_t out[32])
{
    int status = P256_INVALID_PUBKEY;
    if (point[0] == 4) {
        status = p256_ecdh_shared_secret(out, key, point + 1);
    }
    if (status != P256_SUCCESS) {
        zeroize(out, 32);
    }
    return status;
}

int manekey_compact_p256_sign(const uint8_t key[32], const uint8_t *hash,
                            size_t size, uint8_t out[64])
{
    /* Reject invalid keys before p256-m requests or derives a signing nonce. */
    uint32_t scalar[8];
    int status = scalar_from_bytes(scalar, key);
    zeroize(scalar, sizeof scalar);
    if (status == 0) {
        status = p256_ecdsa_sign(out, key, hash, size);
    } else {
        status = P256_INVALID_PRIVKEY;
    }
    if (status != P256_SUCCESS) {
        zeroize(out, 64);
    }
    return status;
}
