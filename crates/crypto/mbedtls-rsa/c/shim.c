#include <mbedtls/asn1write.h>
#include <mbedtls/pk.h>
#include <mbedtls/rsa.h>
#include <mbedtls/sha256.h>
#include <mbedtls/platform_util.h>
#ifdef MANEKEY_EXPERIMENTAL_EXP_MOD_CORE
#include "experimental-progress.h"
#endif

int manekey_mbed_test_prime(unsigned value, int (*rng)(void *, unsigned char *, size_t), void *state)
{
    mbedtls_mpi x;
    int rc;
    mbedtls_mpi_init(&x);
    rc = mbedtls_mpi_lset(&x, value);
    if (rc == 0) rc = mbedtls_mpi_is_prime_ext(&x, 8, rng, state);
    mbedtls_mpi_free(&x);
    return rc;
}
#include <string.h>

#ifdef MANEKEY_EXPERIMENTAL_EXTERNAL_KEYGEN
extern int manekey_external_rsa_keygen(unsigned bits, unsigned char *p,
    unsigned char *q, size_t factor_size,
    int (*rng)(void *, unsigned char *, size_t), void *state);

static int external_rsa_keygen(mbedtls_rsa_context *rsa, unsigned bits,
    int (*rng)(void *, unsigned char *, size_t), void *state)
{
    unsigned char p[128] = {0}, q[128] = {0};
    static const unsigned char exponent[] = {1, 0, 1};
    int rc = -1;
    if (bits != 2048) goto done;
    if (manekey_external_rsa_keygen(bits, p, q, sizeof(p), rng, state) != 0) goto done;
    rc = mbedtls_rsa_import_raw(rsa, NULL, 0, p, sizeof(p), q, sizeof(q),
                                NULL, 0, exponent, sizeof(exponent));
    if (rc == 0) rc = mbedtls_rsa_complete(rsa);
done:
    mbedtls_platform_zeroize(p, sizeof(p));
    mbedtls_platform_zeroize(q, sizeof(q));
    return rc;
}
#endif

#ifdef MANEKEY_COOPERATIVE_KEYGEN
typedef struct {
    mbedtls_pk_context pk;
    mbedtls_mpi p, q;
    unsigned bits, phase;
} manekey_rsa_generation;

void manekey_mbed_rsa_generation_free(void *ptr)
{
    manekey_rsa_generation *g = ptr;
    if (g == NULL) return;
    mbedtls_pk_free(&g->pk);
    mbedtls_mpi_free(&g->p);
    mbedtls_mpi_free(&g->q);
    mbedtls_platform_zeroize(g, sizeof(*g));
    manekey_mbed_free(g);
}

void *manekey_mbed_rsa_generation_new(unsigned bits)
{
    manekey_rsa_generation *g;
    if (bits != 2048 && bits != 3072) return NULL;
    g = manekey_mbed_calloc(1, sizeof(*g));
    if (g == NULL) return NULL;
    mbedtls_pk_init(&g->pk);
    mbedtls_mpi_init(&g->p);
    mbedtls_mpi_init(&g->q);
    g->bits = bits;
    return g;
}
#endif

static int validate(mbedtls_rsa_context *rsa, unsigned bits, int private_key)
{
    mbedtls_mpi exponent;
    int rc;
    mbedtls_mpi_init(&exponent);
    rc = mbedtls_rsa_export(rsa, NULL, NULL, NULL, NULL, &exponent);
    if (rc == 0 && (mbedtls_rsa_get_bitlen(rsa) != bits ||
                   mbedtls_mpi_cmp_int(&exponent, 65537) != 0)) rc = -1;
    if (rc == 0) rc = private_key ? mbedtls_rsa_check_privkey(rsa) : mbedtls_rsa_check_pubkey(rsa);
    mbedtls_mpi_free(&exponent);
    return rc;
}

#ifdef MANEKEY_EXPERIMENTAL_EXP_MOD_CORE
/* Internal raw RSA entry for trusted callers; padding belongs to the caller. */
int manekey_mbed_rsa_private_progress(unsigned bits,
    const unsigned char *key, size_t key_length,
    const unsigned char *input, size_t input_length, unsigned char *out, size_t capacity,
    int (*rng)(void *, unsigned char *, size_t), void *rng_ctx,
    int (*progress)(void *), void *progress_ctx)
{
    mbedtls_pk_context pk;
    int rc = -1;
    mbedtls_pk_init(&pk);
    if ((bits != 2048 && bits != 3072) || key_length > 8192 ||
        input_length != bits / 8 || capacity < bits / 8) goto done;
    if (mbedtls_pk_parse_key(&pk, key, key_length, NULL, 0, rng, rng_ctx) != 0 ||
        mbedtls_pk_get_type(&pk) != MBEDTLS_PK_RSA ||
        validate(mbedtls_pk_rsa(pk), bits, 1) != 0) goto done;
    rc = manekey_mbedtls_rsa_private_progress(mbedtls_pk_rsa(pk), rng, rng_ctx,
                                               input, out, progress, progress_ctx);
done:
    mbedtls_pk_free(&pk);
    if (rc != 0) mbedtls_platform_zeroize(out, capacity);
    return rc;
}

int manekey_mbed_rsa_v15_progress(unsigned op, unsigned bits,
    const unsigned char *key, size_t key_length,
    const unsigned char *input, size_t input_length, unsigned char *out, size_t capacity,
    int (*rng)(void *, unsigned char *, size_t), void *rng_ctx,
    int (*progress)(void *), void *progress_ctx)
{
    mbedtls_pk_context pk;
    unsigned char hash[32] = {0};
    size_t length = 0;
    int rc = -1;
    mbedtls_pk_init(&pk);
    if ((bits != 2048 && bits != 3072) || key_length > 8192 || capacity < bits / 8)
        goto done;
    {
        unsigned char *cursor = (unsigned char *) key;
        size_t der_length;
        if (mbedtls_asn1_get_tag(&cursor, key + key_length, &der_length,
                MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0 ||
            der_length != (size_t) (key + key_length - cursor)) goto done;
    }
    if (mbedtls_pk_parse_key(&pk, key, key_length, NULL, 0, rng, rng_ctx) != 0 ||
        mbedtls_pk_get_type(&pk) != MBEDTLS_PK_RSA ||
        validate(mbedtls_pk_rsa(pk), bits, 1) != 0) goto done;
    rc = -3;
    if (op == 2 || op == 4) {
        rc = mbedtls_sha256(input, input_length, hash, 0);
        if (rc == 0 && op == 2)
            rc = manekey_rsa_v15_sign_progress(mbedtls_pk_rsa(pk), rng, rng_ctx,
                MBEDTLS_MD_SHA256, 32, hash, out, progress, progress_ctx);
        if (rc == 0 && op == 4) {
            mbedtls_rsa_set_padding(mbedtls_pk_rsa(pk), MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA256);
            rc = manekey_rsa_pss_sign_progress(mbedtls_pk_rsa(pk), rng, rng_ctx,
                MBEDTLS_MD_SHA256, 32, hash, 32, out, progress, progress_ctx);
        }
        if (rc == 0) rc = (int) (bits / 8);
    } else if (op == 5 && input_length == bits / 8) {
        rc = manekey_mbedtls_rsa_private_progress(mbedtls_pk_rsa(pk), rng, rng_ctx,
            input, out, progress, progress_ctx);
        if (rc == 0) rc = (int) (bits / 8);
    } else if (op == 6 && input_length != 0 && input_length <= 102) {
        rc = manekey_rsa_v15_sign_progress(mbedtls_pk_rsa(pk), rng, rng_ctx,
            MBEDTLS_MD_NONE, (unsigned) input_length, input, out, progress, progress_ctx);
        if (rc == 0) rc = (int) (bits / 8);
    } else if (op == 7 && input_length == bits / 8) {
        rc = manekey_rsa_v15_decrypt_progress(mbedtls_pk_rsa(pk), rng, rng_ctx,
            &length, input, out, capacity, progress, progress_ctx);
        if (rc == 0) rc = (int) length;
    }
done:
    mbedtls_platform_zeroize(hash, sizeof(hash));
    mbedtls_pk_free(&pk);
    if (rc < 0) mbedtls_platform_zeroize(out, capacity);
    return rc;
}
#endif

static int private_der(mbedtls_pk_context *pk, unsigned char *out, size_t capacity)
{
    static const unsigned char algorithm[] = {0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00};
    unsigned char *p;
    int rc = mbedtls_pk_write_key_der(pk, out, capacity);
    size_t length;
    if (rc < 0) return rc;
    length = (size_t) rc;
    p = out + capacity - length;
    /* Wrap the library's PKCS#1 DER with the PKCS#8 PrivateKeyInfo fields. */
#define ADD(expression) do { rc = (expression); if (rc < 0) return rc; length += (size_t) rc; } while (0)
    ADD(mbedtls_asn1_write_len(&p, out, length));
    ADD(mbedtls_asn1_write_tag(&p, out, MBEDTLS_ASN1_OCTET_STRING));
    ADD(mbedtls_asn1_write_raw_buffer(&p, out, algorithm, sizeof(algorithm)));
    ADD(mbedtls_asn1_write_int(&p, out, 0));
    ADD(mbedtls_asn1_write_len(&p, out, length));
    ADD(mbedtls_asn1_write_tag(&p, out, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
#undef ADD
    memmove(out, p, length);
    return (int) length;
}

#ifdef MANEKEY_EXPERIMENTAL_RESTARTABLE_EXP
int manekey_restartable_validate_key(mbedtls_rsa_context *rsa, unsigned bits)
{
    return validate(rsa, bits, 1);
}

int manekey_restartable_private_der(mbedtls_pk_context *pk, unsigned char *out, size_t capacity)
{
    return private_der(pk, out, capacity);
}
#endif

#ifdef MANEKEY_COOPERATIVE_KEYGEN
/* One random candidate per call; primality testing has no time bound. */
int manekey_mbed_rsa_generation_step(void *ptr, unsigned char *out, size_t capacity,
                                      int (*rng)(void *, unsigned char *, size_t), void *state,
                                      int (*progress)(void *), void *progress_ctx)
{
    manekey_rsa_generation *g = ptr;
    unsigned char candidate[192];
    mbedtls_mpi x, h, e, d;
    mbedtls_rsa_context *rsa;
    size_t n;
    int rc = -1;
    if (g == NULL || g->phase > 1 || capacity < 2048) return -1;
    n = g->bits / 16;
    mbedtls_mpi_init(&x); mbedtls_mpi_init(&h);
    mbedtls_mpi_init(&e); mbedtls_mpi_init(&d);
    memset(candidate, 0, sizeof(candidate));
    if (rng(state, candidate, n) != 0) goto done;
    /* The acceptance threshold already requires this bit. Mapping both
       possible input values to one preserves the conditional distribution. */
    candidate[0] |= 0x80;
    static const unsigned char threshold32[] = {0xb5, 0x04, 0xf3, 0x34};
    static const unsigned char threshold64[] = {0xb5, 0x04, 0xf3, 0x33, 0xf9, 0xde, 0x64, 0x85};
    if (sizeof(mbedtls_mpi_uint) != 4 && sizeof(mbedtls_mpi_uint) != 8) goto done;
    if (memcmp(candidate, sizeof(mbedtls_mpi_uint) == 4 ? threshold32 : threshold64,
               sizeof(mbedtls_mpi_uint)) < 0) {
        rc = 0; goto done;
    }
    candidate[n - 1] |= 1;
    if (mbedtls_mpi_read_binary(&x, candidate, n) != 0) goto done;
#ifdef MANEKEY_EXPERIMENTAL_EXP_MOD_CORE
    rc = mbedtls_mpi_is_prime_ext_progress(&x, g->bits == 2048 ? 6 : 4,
                                            rng, state, progress, progress_ctx);
    if (rc == MANEKEY_MPI_ERR_CANCELLED) goto done;
#else
    (void) progress; (void) progress_ctx;
    rc = mbedtls_mpi_is_prime_ext(&x, g->bits == 2048 ? 6 : 4, rng, state);
#endif
    if (rc == MBEDTLS_ERR_MPI_NOT_ACCEPTABLE) { rc = 0; goto done; }
    if (rc != 0) { rc = -1; goto done; }
    if (g->phase == 0) {
        if (mbedtls_mpi_copy(&g->p, &x) != 0) { rc = -1; goto done; }
        g->phase = 1; rc = 0; goto done;
    }
    if (mbedtls_mpi_copy(&g->q, &x) != 0 ||
        mbedtls_mpi_sub_mpi(&h, &g->p, &g->q) != 0) { rc = -1; goto done; }
    if (mbedtls_mpi_bitlen(&h) <= g->bits / 2 - 99) goto retry;
    if (mbedtls_mpi_cmp_mpi(&g->p, &g->q) < 0) mbedtls_mpi_swap(&g->p, &g->q);
    if (mbedtls_mpi_lset(&e, 65537) != 0 ||
        mbedtls_mpi_sub_int(&h, &g->p, 1) != 0 ||
        mbedtls_mpi_gcd(&d, &h, &e) != 0) { rc = -1; goto done; }
    if (mbedtls_mpi_cmp_int(&d, 1) != 0) goto retry;
    if (mbedtls_mpi_sub_int(&h, &g->q, 1) != 0 ||
        mbedtls_mpi_gcd(&d, &h, &e) != 0) { rc = -1; goto done; }
    if (mbedtls_mpi_cmp_int(&d, 1) != 0) goto retry;
    if (mbedtls_pk_setup(&g->pk, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA)) != 0) { rc = -1; goto done; }
    rsa = mbedtls_pk_rsa(g->pk);
    if (mbedtls_rsa_import(rsa, NULL, &g->p, &g->q, NULL, &e) != 0 ||
        mbedtls_rsa_complete(rsa) != 0 ||
        mbedtls_rsa_export(rsa, NULL, NULL, NULL, &d, NULL) != 0) { rc = -1; goto done; }
    if (mbedtls_mpi_bitlen(&d) <= g->bits / 2) {
        mbedtls_pk_free(&g->pk); mbedtls_pk_init(&g->pk); goto retry;
    }
    if (validate(rsa, g->bits, 1) != 0) { rc = -1; goto done; }
    rc = private_der(&g->pk, out, capacity);
    if (rc <= 0) { rc = -1; goto done; }
    g->phase = 2;
    goto done;
retry:
    mbedtls_mpi_free(&g->p); mbedtls_mpi_init(&g->p);
    mbedtls_mpi_free(&g->q); mbedtls_mpi_init(&g->q);
    g->phase = 0; rc = 0;
done:
    mbedtls_platform_zeroize(candidate, sizeof(candidate));
    mbedtls_mpi_free(&x); mbedtls_mpi_free(&h);
    mbedtls_mpi_free(&e); mbedtls_mpi_free(&d);
    if (rc <= 0) mbedtls_platform_zeroize(out, capacity);
    return rc;
}
#endif

/* Public operations stay separate so restartable-only builds do not retain the
 * synchronous private-operation dispatcher. Private DER is still parsed when
 * deriving its public component, using the same validation as the dispatcher. */
int manekey_mbed_rsa_public(unsigned op, unsigned bits,
                            const unsigned char *key, size_t key_length,
                            const unsigned char *input, size_t input_length,
                            const unsigned char *signature, size_t signature_length,
                            unsigned char *out, size_t capacity,
                            int (*rng)(void *, unsigned char *, size_t), void *state)
{
    mbedtls_pk_context pk;
    mbedtls_rsa_context *rsa;
    unsigned char hash[32];
    unsigned char *cursor = (unsigned char *) key;
    size_t der_length;
    int rc;
    const int public_key = op == 3 || op == 9;
    mbedtls_pk_init(&pk);
    memset(hash, 0, sizeof(hash));
    if (op != 1 && op != 3 && op != 8 && op != 9) { rc = -3; goto done; }
    rc = mbedtls_asn1_get_tag(&cursor, key + key_length, &der_length,
                              MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE);
    if (rc != 0 || der_length != (size_t) (key + key_length - cursor)) { rc = -1; goto done; }
    if (public_key) rc = mbedtls_pk_parse_public_key(&pk, key, key_length);
    else rc = mbedtls_pk_parse_key(&pk, key, key_length, NULL, 0, rng, state);
    if (rc != 0 || mbedtls_pk_get_type(&pk) != MBEDTLS_PK_RSA) { rc = -1; goto done; }
    rsa = mbedtls_pk_rsa(pk);
    if (validate(rsa, bits, !public_key) != 0) { rc = -1; goto done; }
    if (op == 1) {
        rc = mbedtls_pk_write_pubkey_der(&pk, out, capacity);
        if (rc > 0) memmove(out, out + capacity - (size_t) rc, (size_t) rc);
    } else if (op == 8 || op == 9) {
        if (capacity < bits / 8) { rc = -2; goto done; }
        rc = mbedtls_rsa_export_raw(rsa, out, bits / 8, NULL, 0, NULL, 0, NULL, 0, NULL, 0);
        if (rc == 0) rc = (int) (bits / 8);
    } else {
        rc = mbedtls_sha256(input, input_length, hash, 0);
        if (rc != 0) goto done;
        if (signature_length != bits / 8) { rc = -3; goto done; }
        rc = mbedtls_rsa_rsassa_pkcs1_v15_verify(rsa, MBEDTLS_MD_SHA256, 32, hash, signature);
    }
done:
    mbedtls_platform_zeroize(hash, sizeof(hash));
    mbedtls_pk_free(&pk);
    if (rc < 0 && capacity != 0) mbedtls_platform_zeroize(out, capacity);
    return rc;
}

/* All key bytes and raw private operations are reachable only through trusted Rust APIs. */
int manekey_mbed_rsa(unsigned op, unsigned bits,
                     const unsigned char *key, size_t key_length,
                     const unsigned char *input, size_t input_length,
                     const unsigned char *signature, size_t signature_length,
                     unsigned char *out, size_t capacity,
                     int (*rng)(void *, unsigned char *, size_t), void *state)
{
    mbedtls_pk_context pk;
    mbedtls_rsa_context *rsa;
    unsigned char hash[32];
    size_t length = 0;
    int rc;
    const int public_key = op == 3 || op == 9;
    mbedtls_pk_init(&pk);
    memset(hash, 0, sizeof(hash));
    if (op != 0) {
        unsigned char *cursor = (unsigned char *) key;
        size_t der_length;
        rc = mbedtls_asn1_get_tag(&cursor, key + key_length, &der_length,
                                 MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE);
        if (rc != 0 || der_length != (size_t) (key + key_length - cursor)) { rc = -1; goto done; }
    }
    if (op == 0) {
        rc = mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA));
        if (rc == 0) {
#ifdef MANEKEY_EXPERIMENTAL_EXTERNAL_KEYGEN
            rc = external_rsa_keygen(mbedtls_pk_rsa(pk), bits, rng, state);
#else
            rc = mbedtls_rsa_gen_key(mbedtls_pk_rsa(pk), rng, state, bits, 65537);
#endif
        }
    } else if (public_key) {
        rc = mbedtls_pk_parse_public_key(&pk, key, key_length);
    } else {
        rc = mbedtls_pk_parse_key(&pk, key, key_length, NULL, 0, rng, state);
    }
    if (rc != 0 || mbedtls_pk_get_type(&pk) != MBEDTLS_PK_RSA) { rc = -1; goto done; }
    rsa = mbedtls_pk_rsa(pk);
    if (validate(rsa, bits, !public_key) != 0) { rc = -1; goto done; }
    if (op == 0) {
        rc = private_der(&pk, out, capacity);
        goto done;
    }
    if (op == 1) {
        rc = mbedtls_pk_write_pubkey_der(&pk, out, capacity);
        if (rc > 0) memmove(out, out + capacity - (size_t) rc, (size_t) rc);
        goto done;
    }
    if (op == 8 || op == 9) {
        if (capacity < bits / 8) { rc = -2; goto done; }
        rc = mbedtls_rsa_export_raw(rsa, out, bits / 8, NULL, 0, NULL, 0, NULL, 0, NULL, 0);
        if (rc == 0) rc = (int) (bits / 8);
        goto done;
    }
    if (op == 2 || op == 3 || op == 4) {
        rc = mbedtls_sha256(input, input_length, hash, 0);
        if (rc != 0) goto done;
    }
    if (op == 3) {
        if (signature_length != bits / 8) { rc = -3; goto done; }
        rc = mbedtls_rsa_rsassa_pkcs1_v15_verify(rsa, MBEDTLS_MD_SHA256, 32, hash, signature);
        goto done;
    }
    if (capacity < bits / 8) { rc = -2; goto done; }
    switch (op) {
    case 2:
        rc = mbedtls_rsa_rsassa_pkcs1_v15_sign(rsa, rng, state, MBEDTLS_MD_SHA256, 32, hash, out);
        break;
    case 4:
        mbedtls_rsa_set_padding(rsa, MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA256);
        rc = mbedtls_rsa_rsassa_pss_sign_ext(rsa, rng, state, MBEDTLS_MD_SHA256, 32, hash, 32, out);
        break;
    case 5:
        if (input_length != bits / 8) { rc = -3; break; }
        rc = mbedtls_rsa_private(rsa, rng, state, input, out);
        break;
    case 6:
        if (input_length == 0 || input_length > 102) { rc = -3; break; }
        rc = mbedtls_rsa_rsassa_pkcs1_v15_sign(rsa, rng, state, MBEDTLS_MD_NONE,
                                             (unsigned) input_length, input, out);
        break;
    case 7:
        if (input_length != bits / 8) { rc = -3; break; }
        rc = mbedtls_rsa_rsaes_pkcs1_v15_decrypt(rsa, rng, state, &length, input, out, capacity);
        if (rc == 0) rc = (int) length;
        goto done;
    default: rc = -3;
    }
    if (rc == 0) rc = (int) (bits / 8);
done:
    mbedtls_platform_zeroize(hash, sizeof(hash));
    mbedtls_pk_free(&pk);
    if (rc < 0 && capacity != 0) mbedtls_platform_zeroize(out, capacity);
    return rc;
}
