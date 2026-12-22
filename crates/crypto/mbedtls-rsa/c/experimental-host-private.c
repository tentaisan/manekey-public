/* Experimental private operations; embedded use is not product-qualified. */
#if !defined(MANEKEY_HOST_CRT_EXPERIMENT) || !defined(MANEKEY_PRIVATE_EMBEDDED_EXPERIMENT)
#error "explicit private-operation experiment required"
#endif
#include <string.h>
#include <mbedtls/asn1.h>
#include <mbedtls/constant_time.h>
#include <mbedtls/pk.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/rsa.h>
#include "rsa_alt_helpers.h"
#include "experimental-host-private.h"
#include "experimental-restartable-private.h"

#ifdef MANEKEY_PRIVATE_EMBEDDED_EXPERIMENT
const volatile unsigned MANEKEY_RSA_EMBEDDED_EXPERIMENT = 0x4d4b4558;
#endif

/* Exported without changing their bodies by the verified 3.6.7 build. */
int rsa_rsassa_pkcs1_v15_encode(mbedtls_md_type_t, unsigned int,
                                const unsigned char *, size_t, unsigned char *);
int mbedtls_ct_rsaes_pkcs1_v15_unpadding(unsigned char *, size_t,
                                         unsigned char *, size_t, size_t *);
int rsa_check_context(const mbedtls_rsa_context *, int, int);

typedef struct {
    manekey_experimental_private private_state;
    manekey_experimental_crt_branch verify_exp;
    mbedtls_pk_context pk;
    unsigned char digest_info[102];
    unsigned char input[384];
    unsigned char expected[384];
    unsigned char *key;
    size_t key_len, digest_len, width, result_len;
    unsigned bits, op, phase, validate_step;
} host_private;



void manekey_host_rsa_private_free(void *ptr)
{
    host_private *s = ptr;
    if (!s) return;
    manekey_experimental_private_cancel(&s->private_state);
    manekey_experimental_crt_branch_cancel(&s->verify_exp);
    mbedtls_pk_free(&s->pk);
    manekey_mbed_free(s->key);
    mbedtls_platform_zeroize(s, sizeof(*s));
    manekey_mbed_free(s);
}

void *manekey_host_rsa_private_new(unsigned bits, unsigned op,
    const unsigned char *key, size_t key_len,
    const unsigned char *input, size_t input_len)
{
#ifdef MANEKEY_PRIVATE_EMBEDDED_EXPERIMENT
    (void) MANEKEY_RSA_EMBEDDED_EXPERIMENT;
#endif
    host_private *s = NULL;
    unsigned char *cursor;
    size_t der_len, width = bits / 8;
    int ok = 0;
    if ((bits != 2048 && bits != 3072) || !key || !input ||
        key_len == 0 || key_len > 8192 ||
        !((op == 6 && input_len > 0 && input_len <= 102) ||
          ((op == 5 || op == 7) && input_len == width))) goto done;
    cursor = (unsigned char *) key;
    if (mbedtls_asn1_get_tag(&cursor, key + key_len, &der_len,
            MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0 ||
        der_len != (size_t) (key + key_len - cursor)) goto done;
    s = manekey_mbed_calloc(1, sizeof(*s));
    if (!s) goto done;
    mbedtls_pk_init(&s->pk);
    s->key = manekey_mbed_calloc(1, key_len);
    if (!s->key) goto done;
    memcpy(s->key, key, key_len); s->key_len = key_len;
    if (op == 6) {
        memcpy(s->digest_info, input, input_len);
        s->digest_len = input_len;
    } else {
        memcpy(s->input, input, width);
        memcpy(s->expected, input, width);
    }
    s->bits = bits; s->width = width; s->op = op; s->phase = 1; ok = 1;
done:
    if (!ok) { manekey_host_rsa_private_free(s); s = NULL; }
    return s;
}

static int begin_private(host_private *s)
{
    mbedtls_mpi n, e, p, q, dp, dq, qp, value;
    int rc = -1;
    mbedtls_mpi_init(&n); mbedtls_mpi_init(&e); mbedtls_mpi_init(&p);
    mbedtls_mpi_init(&q); mbedtls_mpi_init(&dp); mbedtls_mpi_init(&dq);
    mbedtls_mpi_init(&qp); mbedtls_mpi_init(&value);
    mbedtls_rsa_context *rsa = mbedtls_pk_rsa(s->pk);
    if (mbedtls_rsa_export(rsa, &n, &p, &q, NULL, &e) != 0 ||
        mbedtls_mpi_cmp_int(&e, 65537) != 0 ||
        mbedtls_rsa_export_crt(rsa, &dp, &dq, &qp) != 0) goto done;
    if (s->op == 6 && rsa_rsassa_pkcs1_v15_encode(MBEDTLS_MD_NONE,
            (unsigned) s->digest_len, s->digest_info, s->width, s->input) != 0) goto done;
    if (mbedtls_mpi_read_binary(&value, s->input, s->width) != 0 ||
        manekey_experimental_private_begin(&s->private_state, &value, &n, &e,
            &p, &q, &dp, &dq, &qp) != 0) goto done;
    rc = 0;
done:
    mbedtls_platform_zeroize(s->input, sizeof(s->input));
    mbedtls_mpi_free(&n); mbedtls_mpi_free(&e); mbedtls_mpi_free(&p);
    mbedtls_mpi_free(&q); mbedtls_mpi_free(&dp); mbedtls_mpi_free(&dq);
    mbedtls_mpi_free(&qp); mbedtls_mpi_free(&value);
    return rc;
}

static int begin_verify(host_private *s)
{
    mbedtls_mpi n, e, signature;
    int rc = -1;
    mbedtls_mpi_init(&n); mbedtls_mpi_init(&e); mbedtls_mpi_init(&signature);
    if (mbedtls_rsa_export(mbedtls_pk_rsa(s->pk), &n, NULL, NULL, NULL, &e) != 0 ||
        mbedtls_mpi_read_binary(&signature, s->input, s->width) != 0 ||
        mbedtls_mpi_cmp_mpi(&signature, &n) >= 0 ||
        (s->op == 6 && rsa_rsassa_pkcs1_v15_encode(MBEDTLS_MD_NONE,
            (unsigned) s->digest_len, s->digest_info, s->width, s->expected) != 0) ||
        manekey_experimental_crt_branch_init(&s->verify_exp, &signature, &n, &e,
            e.MBEDTLS_PRIVATE(n)) != 0) goto done;
    rc = 0;
done:
    mbedtls_mpi_free(&n); mbedtls_mpi_free(&e); mbedtls_mpi_free(&signature);
    return rc;
}

int manekey_host_rsa_private_step(void *ptr, unsigned char *out, size_t cap,
    size_t budget, size_t *out_len,
    int (*rng)(void *, unsigned char *, size_t), void *ctx)
{
    host_private *s = ptr;
    unsigned char result[384] = {0};
    mbedtls_mpi value;
    size_t length = 0;
    int rc = -1, step;
    mbedtls_mpi_init(&value);
    if (out_len) *out_len = 0;
    if (out && cap) mbedtls_platform_zeroize(out, cap);
    if (!s || !s->phase || !out || !out_len || !rng || cap < s->width || !budget) goto done;
    if (s->phase == 1) {
        if (mbedtls_pk_parse_key(&s->pk, s->key, s->key_len, NULL, 0, rng, ctx) != 0 ||
            mbedtls_pk_get_type(&s->pk) != MBEDTLS_PK_RSA) goto done;
        manekey_mbed_free(s->key); s->key = NULL; s->key_len = 0;
        s->phase++; rc = 0; goto done;
    }
    if (s->phase == 2) {
        mbedtls_rsa_context *rsa = mbedtls_pk_rsa(s->pk);
        if (s->validate_step == 0) {
            if (mbedtls_rsa_get_bitlen(rsa) != s->bits || mbedtls_rsa_check_pubkey(rsa) != 0 ||
                rsa_check_context(rsa, 1, 1) != 0) goto done;
        } else if (s->validate_step == 1) {
            if (mbedtls_rsa_validate_params(&rsa->MBEDTLS_PRIVATE(N), &rsa->MBEDTLS_PRIVATE(P),
                    &rsa->MBEDTLS_PRIVATE(Q), &rsa->MBEDTLS_PRIVATE(D), &rsa->MBEDTLS_PRIVATE(E),
                    NULL, NULL) != 0) goto done;
        } else if (s->validate_step == 2) {
            if (mbedtls_rsa_validate_crt(&rsa->MBEDTLS_PRIVATE(P), &rsa->MBEDTLS_PRIVATE(Q),
                    &rsa->MBEDTLS_PRIVATE(D), &rsa->MBEDTLS_PRIVATE(DP),
                    &rsa->MBEDTLS_PRIVATE(DQ), &rsa->MBEDTLS_PRIVATE(QP)) != 0) goto done;
            s->phase++;
        } else goto done;
        s->validate_step++; rc = 0; goto done;
    }
    if (s->phase == 3) {
        if (begin_private(s) != 0) goto done;
        s->phase++; rc = 0; goto done;
    }
    if (s->phase == 4) {
        step = manekey_experimental_private_prepare(&s->private_state, budget, rng, ctx);
        if (step < 0) goto done;
        if (step == 1) s->phase++;
        rc = 0; goto done;
    }
    if (s->phase == 5) {
        step = manekey_experimental_private_step(&s->private_state, budget);
        if (step < 0) goto done;
        if (step == 1) s->phase++;
        rc = 0; goto done;
    }
    if (s->phase == 6) {
        step = manekey_experimental_private_finish_step(&s->private_state, budget);
        if (step < 0) goto done;
        if (step == 1) s->phase++;
        rc = 0; goto done;
    }
    if (s->phase == 7) {
        if (manekey_experimental_private_finish(&s->private_state, &value) != 0 ||
            mbedtls_mpi_write_binary(&value, s->input, s->width) != 0) goto done;
        s->phase++; rc = 0; goto done;
    }
    if (s->phase == 8) {
        if (!s->verify_exp.exp.scratch && begin_verify(s) != 0) goto done;
        step = manekey_experimental_crt_branch_step(&s->verify_exp, 1);
        if (step < 0) goto done;
        if (!step) { rc = 0; goto done; }
        if (mbedtls_mpi_write_binary(&s->verify_exp.result, result, s->width) != 0 ||
            mbedtls_ct_memcmp(result, s->expected, s->width) != 0) goto done;
        manekey_experimental_crt_branch_cancel(&s->verify_exp);
        mbedtls_platform_zeroize(s->expected, sizeof(s->expected));
        if (s->op == 6) {
            length = s->width;
        } else if (s->op == 5) {
            length = s->width;
        } else {
            if (mbedtls_ct_rsaes_pkcs1_v15_unpadding(s->input, s->width, result,
                                                      s->width, &length) != 0) goto done;
            mbedtls_platform_zeroize(s->input, sizeof(s->input));
            memcpy(s->input, result, length);
        }
        s->result_len = length;
        s->phase++; rc = 0; goto done;
    }
    if (s->phase != 9 || s->result_len > s->width) goto done;
    memcpy(out, s->input, s->result_len);
    *out_len = s->result_len;
    rc = 1;
done:
    if (s && rc != 0) {
        manekey_experimental_private_cancel(&s->private_state);
        manekey_experimental_crt_branch_cancel(&s->verify_exp);
        mbedtls_pk_free(&s->pk);
        mbedtls_platform_zeroize(s->digest_info, sizeof(s->digest_info));
        manekey_mbed_free(s->key); s->key = NULL;
        mbedtls_platform_zeroize(s->input, sizeof(s->input));
        mbedtls_platform_zeroize(s->expected, sizeof(s->expected));
        s->phase = 0;
    }
    mbedtls_mpi_free(&value);
    mbedtls_platform_zeroize(result, sizeof(result));
    return rc;
}
