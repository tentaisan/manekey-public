/* SPDX-License-Identifier: Apache-2.0
 * Experimental RSA key generation based on the existing ManeKey shim and
 * Apache-2.0 Mbed TLS 3.6.7. Not qualified for production. */
#include <stdint.h>
#include <string.h>
#include "mbedtls/pk.h"
#include "mbedtls/rsa.h"
#include "mbedtls/platform_util.h"
#include "rsa_alt_helpers.h"
#include "experimental-restartable-prime.h"

int manekey_mpi_check_small_factors(const mbedtls_mpi *);
int manekey_restartable_validate_key(mbedtls_rsa_context *, unsigned);
int manekey_restartable_private_der(mbedtls_pk_context *, unsigned char *, size_t);

typedef struct {
    mbedtls_pk_context pk;
    mbedtls_mpi p, q, candidate;
    manekey_restartable_prime prime;
    unsigned bits, phase, have_p, finish_phase;
} restartable_keygen;

void manekey_restartable_keygen_free(void *ptr)
{
    restartable_keygen *g = ptr;
    if (!g) return;
    manekey_restartable_prime_cancel(&g->prime);
    mbedtls_pk_free(&g->pk);
    mbedtls_mpi_free(&g->candidate);
    mbedtls_mpi_free(&g->q);
    mbedtls_mpi_free(&g->p);
    mbedtls_platform_zeroize(g, sizeof(*g));
    manekey_mbed_free(g);
}

void *manekey_restartable_keygen_new(unsigned bits)
{
    if (bits != 2048 && bits != 3072) return NULL;
    restartable_keygen *g = manekey_mbed_calloc(1, sizeof(*g));
    if (!g) return NULL;
    mbedtls_pk_init(&g->pk);
    mbedtls_mpi_init(&g->p); mbedtls_mpi_init(&g->q);
    mbedtls_mpi_init(&g->candidate);
    g->bits = bits;
    return g;
}

static int finish_key(restartable_keygen *g, unsigned char *out, size_t capacity)
{
    mbedtls_mpi h, e, d;
    mbedtls_rsa_context *rsa;
    int rc = -1;
    mbedtls_mpi_init(&h); mbedtls_mpi_init(&e); mbedtls_mpi_init(&d);
    switch (g->finish_phase) {
    case 0:
        if (mbedtls_mpi_sub_mpi(&h, &g->p, &g->q) != 0) goto done;
        if (mbedtls_mpi_bitlen(&h) <= g->bits / 2 - 99) goto retry;
        if (mbedtls_mpi_cmp_mpi(&g->p, &g->q) < 0) mbedtls_mpi_swap(&g->p, &g->q);
        break;
    case 1:
    case 2:
        if (mbedtls_mpi_lset(&e, 65537) != 0 ||
            mbedtls_mpi_sub_int(&h, g->finish_phase == 1 ? &g->p : &g->q, 1) != 0 ||
            mbedtls_mpi_gcd(&d, &h, &e) != 0) goto done;
        if (mbedtls_mpi_cmp_int(&d, 1) != 0) goto retry;
        break;
    case 3:
        if (mbedtls_mpi_lset(&e, 65537) != 0 ||
            mbedtls_pk_setup(&g->pk, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA)) != 0) goto done;
        rsa = mbedtls_pk_rsa(g->pk);
        if (mbedtls_rsa_import(rsa, NULL, &g->p, &g->q, NULL, &e) != 0) goto done;
        break;
    case 4:
        /* Use the same Mbed TLS derivation as rsa_complete, but allow the
         * caller to run between the private exponent and CRT derivations. */
        if (mbedtls_mpi_lset(&e, 65537) != 0 ||
            mbedtls_rsa_deduce_private_exponent(&g->p, &g->q, &e, &d) != 0 ||
            mbedtls_rsa_import(mbedtls_pk_rsa(g->pk), NULL, NULL, NULL, &d, NULL) != 0)
            goto done;
        break;
    case 5:
        if (mbedtls_rsa_complete(mbedtls_pk_rsa(g->pk)) != 0) goto done;
        break;
    case 6:
        if (mbedtls_rsa_export(mbedtls_pk_rsa(g->pk), NULL, NULL, NULL, &d, NULL) != 0) goto done;
        if (mbedtls_mpi_bitlen(&d) <= g->bits / 2) {
            mbedtls_pk_free(&g->pk); mbedtls_pk_init(&g->pk); goto retry;
        }
        break;
    case 7:
        if (manekey_restartable_validate_key(mbedtls_pk_rsa(g->pk), g->bits) != 0) goto done;
        break;
    case 8:
        rc = manekey_restartable_private_der(&g->pk, out, capacity);
        if (rc <= 0) rc = -1;
        else g->phase = 3;
        goto done;
    default:
        goto done;
    }
    g->finish_phase++;
    rc = 0;
    goto done;
retry:
    mbedtls_mpi_free(&g->p); mbedtls_mpi_init(&g->p);
    mbedtls_mpi_free(&g->q); mbedtls_mpi_init(&g->q);
    g->have_p = 0; g->phase = 0; g->finish_phase = 0; rc = 0;
done:
    mbedtls_mpi_free(&h); mbedtls_mpi_free(&e); mbedtls_mpi_free(&d);
    return rc;
}

/* 0=pending, >0=PKCS#8 length, <0=error; on error caller destroys state.
 * Each unit can include RNG, a sieve, MPI allocation or a Montgomery operation.
 * Finishing is staged, but each GCD, RSA completion, validation and DER write
 * remains synchronous and variable-time. None is a wall-clock time guarantee. */
int manekey_restartable_keygen_step(void *ptr, unsigned char *out, size_t capacity,
    size_t budget, int (*rng)(void *, unsigned char *, size_t), void *rng_ctx)
{
    restartable_keygen *g = ptr;
    unsigned char candidate[192] = {0};
    static const unsigned char threshold32[] = {0xb5, 0x04, 0xf3, 0x34};
    static const unsigned char threshold64[] = {0xb5, 0x04, 0xf3, 0x33, 0xf9, 0xde, 0x64, 0x85};
    int rc = -1;
    if (!g || !out || capacity < 2048 || !rng || !budget || g->phase > 2) goto done;
    while (budget--) {
        rc = -1;
        if (g->phase == 0) {
            size_t n = g->bits / 16;
            if (rng(rng_ctx, candidate, n) != 0) goto done;
            candidate[0] |= 0x80;
            if (sizeof(mbedtls_mpi_uint) != 4 && sizeof(mbedtls_mpi_uint) != 8) goto done;
            if (memcmp(candidate, sizeof(mbedtls_mpi_uint) == 4 ? threshold32 : threshold64,
                       sizeof(mbedtls_mpi_uint)) < 0) continue;
            candidate[n - 1] |= 1;
            if (mbedtls_mpi_read_binary(&g->candidate, candidate, n) != 0) goto done;
            rc = manekey_mpi_check_small_factors(&g->candidate);
            if (rc == MBEDTLS_ERR_MPI_NOT_ACCEPTABLE) { rc = 0; continue; }
            if (rc != 0) { rc = -1; goto done; }
            rc = manekey_restartable_prime_init(&g->prime, &g->candidate,
                                                 g->bits == 2048 ? 6 : 4, rng, rng_ctx);
            if (rc != 0) { rc = -1; goto done; }
            g->phase = 1;
        } else if (g->phase == 1) {
            /* The caller's callback context may differ between steps. */
            g->prime.rng = rng; g->prime.rng_ctx = rng_ctx;
            rc = manekey_restartable_prime_step(&g->prime);
            if (rc < 0) { rc = -1; goto done; }
            if (rc == 2 || rc == MANEKEY_RESTARTABLE_PRIME_SAMPLING_EXHAUSTED) {
                g->phase = 0; rc = 0; continue;
            }
            if (rc == 1) {
                if (mbedtls_mpi_copy(g->have_p ? &g->q : &g->p, &g->candidate) != 0) {
                    rc = -1; goto done;
                }
                mbedtls_mpi_free(&g->candidate); mbedtls_mpi_init(&g->candidate);
                if (g->have_p) g->phase = 2;
                else { g->have_p = 1; g->phase = 0; }
            }
        } else {
            rc = finish_key(g, out, capacity);
            if (rc != 0 || g->phase == 0) goto done;
        }
    }
    rc = 0;
done:
    /* The Rust RNG callback context is only valid for this call. */
    if (g && g->phase == 1) { g->prime.rng = NULL; g->prime.rng_ctx = NULL; }
    mbedtls_platform_zeroize(candidate, sizeof(candidate));
    if (out && rc <= 0) mbedtls_platform_zeroize(out, capacity);
    return rc;
}
