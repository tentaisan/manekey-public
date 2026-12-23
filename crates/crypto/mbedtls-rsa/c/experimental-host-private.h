/* Host-only research API. Not qualified for product or hardware use. */
#ifndef MANEKEY_EXPERIMENTAL_HOST_PRIVATE_H
#define MANEKEY_EXPERIMENTAL_HOST_PRIVATE_H
#include <stddef.h>

/* op 5 performs a raw private operation; op 6 signs 1..102 bytes of
 * DigestInfo; op 7 decrypts a modulus-sized
 * ciphertext. Only 2048/3072-bit keys with exponent 65537 are accepted.
 * The RNG and its context are used only during each step and are never retained.
 * new copies the key and input. All buffers and out_len
 * must be valid and nonoverlapping. Calls on one state must be serialized.
 * The configured allocator must wipe its complete allocation on free. */
void *manekey_host_rsa_private_new(unsigned bits, unsigned op,
    const unsigned char *key, size_t key_len,
    const unsigned char *input, size_t input_len);
/* Returns 0 while pending, 1 on completion, or -1 on failure. out_len is
 * zero and the entire output is wiped while pending or on failure. Capacity
 * must be at least the modulus width. A terminal state cannot be reused. */
int manekey_host_rsa_private_step(void *ptr, unsigned char *out, size_t cap,
    size_t budget, size_t *out_len,
    int (*rng)(void *, unsigned char *, size_t), void *ctx);
void manekey_host_rsa_private_free(void *ptr);
#endif
