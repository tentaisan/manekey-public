#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "crys_rsa_kg.h"
#include "sns_silib.h"

#define CC_ENABLE (*(volatile uint32_t *)0x5002A500u)
extern int manekey_cc310_lease_acquire(void);
extern void manekey_cc310_lease_release(void);
extern void *manekey_mbed_calloc(size_t count, size_t size);
extern void manekey_mbed_free(void *ptr);

struct keygen_workspace {
    CRYS_RSAUserPrivKey_t private_key;
    CRYS_RSAUserPubKey_t public_key;
    CRYS_RSAKGData_t scratch;
    CRYS_RSAKGFipsContext_t fips;
    CRYSRSAPrivKey_t decoded;
};

struct rng_context { int (*fill)(void *, unsigned char *, size_t); void *state; };

static uint32_t random_bytes(void *ctx, uint16_t length, uint8_t *out) {
    struct rng_context *rng = ctx;
    return rng->fill(rng->state, out, length) == 0 ? 0 : 0xffffffffu;
}

static void wipe(volatile void *ptr, size_t length) {
    volatile uint8_t *p = ptr;
    while (length--) *p++ = 0;
}

static void words_to_be(uint8_t *out, const uint32_t *words, size_t bytes) {
    for (size_t i = 0; i < bytes; i++) {
        size_t j = bytes - 1 - i;
        out[i] = (uint8_t)(words[j / 4] >> (8 * (j % 4)));
    }
}

/* Trial-only ABI: Mbed TLS validates the imported key before serialization. */
int manekey_external_rsa_keygen(unsigned bits, uint8_t *p, uint8_t *q, size_t factor_size,
                                int (*fill)(void *, unsigned char *, size_t), void *state) {
    uint8_t exponent[] = {1, 0, 1};
    struct rng_context rng = {fill, state};
    struct keygen_workspace *work = NULL;
    int result = -1;
    int initialized = 0;
    if (bits != 2048 || factor_size != 128 || !p || !q || !fill) return -1;
    if (!manekey_cc310_lease_acquire()) return -1;
    work = manekey_mbed_calloc(1, sizeof(*work));
    if (!work) goto done;
    CC_ENABLE = 1;
    if (SaSi_LibInit() != 0) goto done;
    initialized = 1;
    if (CRYS_RSA_KG_GenerateKeyPairCRT(&rng, random_bytes, exponent, sizeof(exponent), bits,
                                       &work->private_key, &work->public_key, &work->scratch, &work->fips) != 0) goto done;
    memcpy(&work->decoded, work->private_key.PrivateKeyDbBuff, sizeof(work->decoded));
    if (work->decoded.nSizeInBits != bits || work->decoded.PriveKeyDb.Crt.PSizeInBits > 1024 ||
        work->decoded.PriveKeyDb.Crt.QSizeInBits > 1024 || work->decoded.PriveKeyDb.Crt.PSizeInBits < 1000 ||
        work->decoded.PriveKeyDb.Crt.QSizeInBits < 1000) goto done;
    words_to_be(p, work->decoded.PriveKeyDb.Crt.P, factor_size);
    words_to_be(q, work->decoded.PriveKeyDb.Crt.Q, factor_size);
    result = 0;
done:
    if (result != 0) { wipe(p, factor_size); wipe(q, factor_size); }
    if (initialized) SaSi_LibFini();
    CC_ENABLE = 0;
    if (work) { wipe(work, sizeof(*work)); manekey_mbed_free(work); }
    manekey_cc310_lease_release();
    return result;
}
