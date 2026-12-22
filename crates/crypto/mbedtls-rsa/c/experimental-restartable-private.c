/* SPDX-License-Identifier: Apache-2.0
 * Research prototype based on Mbed TLS 3.6.7 rsa.c; not product connected. */
#ifndef MANEKEY_HOST_CRT_EXPERIMENT
#error "host-only experiment"
#endif
#include <stdint.h>
#include "experimental-restartable-private.h"
#include "bignum_internal.h"
#include "mbedtls/platform_util.h"

#define TRY(x) do { if ((rc = (x)) != 0) goto cleanup; } while (0)

void manekey_experimental_private_cancel(manekey_experimental_private *s)
{
    if (!s) return;
    manekey_experimental_crt_cancel(&s->crt);
    manekey_experimental_crt_branch_cancel(&s->public_exp);
    manekey_restartable_inverse_cancel(&s->inverse);
    mbedtls_mpi_free(&s->n); mbedtls_mpi_free(&s->e);
    mbedtls_mpi_free(&s->p); mbedtls_mpi_free(&s->q);
    mbedtls_mpi_free(&s->qp); mbedtls_mpi_free(&s->input);
    mbedtls_mpi_free(&s->vf);
    mbedtls_mpi_free(&s->dp); mbedtls_mpi_free(&s->dq);
    mbedtls_mpi_free(&s->ap); mbedtls_mpi_free(&s->aq);
    mbedtls_mpi_free(&s->bp); mbedtls_mpi_free(&s->bq);
    mbedtls_mpi_free(&s->vi); mbedtls_mpi_free(&s->result);
    mbedtls_platform_zeroize(s, sizeof(*s));
}

static int combine(mbedtls_mpi *out, const mbedtls_mpi *a, const mbedtls_mpi *b,
                   const mbedtls_mpi *p, const mbedtls_mpi *q, const mbedtls_mpi *qp)
{
    int rc;
    TRY(mbedtls_mpi_sub_mpi(out, a, b));
    TRY(mbedtls_mpi_mul_mpi(out, out, qp));
    TRY(mbedtls_mpi_mod_mpi(out, out, p));
    TRY(mbedtls_mpi_mul_mpi(out, out, q));
    TRY(mbedtls_mpi_add_mpi(out, out, b));
cleanup: return rc;
}

int manekey_experimental_private_begin(manekey_experimental_private *s,
    const mbedtls_mpi *input, const mbedtls_mpi *n, const mbedtls_mpi *e,
    const mbedtls_mpi *p, const mbedtls_mpi *q, const mbedtls_mpi *dp,
    const mbedtls_mpi *dq, const mbedtls_mpi *qp)
{
    int rc = -1, owned = 0;
    if (!s || s->phase) goto cleanup;
    if (!input || !n || !e || !p || !q || !dp || !dq || !qp ||
        mbedtls_mpi_cmp_int(input, 0) < 0 || mbedtls_mpi_cmp_mpi(input, n) >= 0 ||
        mbedtls_mpi_cmp_int(p, 2) <= 0 || mbedtls_mpi_cmp_int(q, 2) <= 0 ||
        !mbedtls_mpi_get_bit(p, 0) || !mbedtls_mpi_get_bit(q, 0) ||
        mbedtls_mpi_cmp_int(e, 0) <= 0 || mbedtls_mpi_cmp_int(dp, 0) <= 0 ||
        mbedtls_mpi_cmp_int(dq, 0) <= 0 || mbedtls_mpi_cmp_int(qp, 0) <= 0) goto cleanup;
    s->phase = 1; owned = 1;
    mbedtls_mpi_init(&s->n); mbedtls_mpi_init(&s->e);
    mbedtls_mpi_init(&s->p); mbedtls_mpi_init(&s->q);
    mbedtls_mpi_init(&s->qp); mbedtls_mpi_init(&s->input);
    mbedtls_mpi_init(&s->vf);
    mbedtls_mpi_init(&s->dp); mbedtls_mpi_init(&s->dq);
    mbedtls_mpi_init(&s->ap); mbedtls_mpi_init(&s->aq);
    mbedtls_mpi_init(&s->bp); mbedtls_mpi_init(&s->bq); mbedtls_mpi_init(&s->vi);
    mbedtls_mpi_init(&s->result);
    TRY(mbedtls_mpi_copy(&s->n, n)); TRY(mbedtls_mpi_copy(&s->e, e));
    TRY(mbedtls_mpi_copy(&s->p, p)); TRY(mbedtls_mpi_copy(&s->q, q));
    /* Use the public modulus width for both branches, including leading zeros. */
    TRY(mbedtls_mpi_grow(&s->p, s->n.MBEDTLS_PRIVATE(n))); TRY(mbedtls_mpi_grow(&s->q, s->n.MBEDTLS_PRIVATE(n)));
    TRY(mbedtls_mpi_copy(&s->qp, qp)); TRY(mbedtls_mpi_copy(&s->input, input));
    TRY(mbedtls_mpi_copy(&s->dp, dp)); TRY(mbedtls_mpi_copy(&s->dq, dq));
cleanup:
    if (rc && owned) manekey_experimental_private_cancel(s);
    return rc;
}

int manekey_experimental_private_prepare(manekey_experimental_private *s,
    size_t budget, int (*rng)(void *, unsigned char *, size_t), void *ctx)
{
    int rc = -1;
    mbedtls_mpi g, r, t;
    mbedtls_mpi_init(&g); mbedtls_mpi_init(&r); mbedtls_mpi_init(&t);
    if (!s || !rng || !budget || s->phase < 1 || s->phase > 8) goto cleanup;
    switch (s->phase) {
    case 1: case 2: {
        mbedtls_mpi *prime = s->phase == 1 ? &s->p : &s->q;
        mbedtls_mpi *factor = s->phase == 1 ? &s->ap : &s->aq;
        mbedtls_mpi *inverse = s->phase == 1 ? &s->bp : &s->bq;
        if (!s->inverse.limbs) {
            TRY(mbedtls_mpi_random(factor, 1, prime, rng, ctx));
            TRY(manekey_restartable_inverse_begin(&s->inverse, factor, prime, s->n.MBEDTLS_PRIVATE(n)));
            rc = 0; goto cleanup;
        }
        rc = manekey_restartable_inverse_step(&s->inverse, budget < 256 ? budget : 256);
        if (rc < 0) goto cleanup;
        if (rc == 0) goto cleanup;
        TRY(manekey_restartable_inverse_finish(&s->inverse, &g, inverse));
        s->inverse_failure |= (unsigned) (mbedtls_mpi_cmp_int(&g, 1) != 0);
        /* Always execute both fixed-count inversions before reporting failure. */
        if (s->phase == 2 && s->inverse_failure) { rc = -1; goto cleanup; }
        break;
    }
    case 3:
        TRY(combine(&s->vf, &s->ap, &s->aq, &s->p, &s->q, &s->qp));
        TRY(combine(&s->vi, &s->bp, &s->bq, &s->p, &s->q, &s->qp));
        mbedtls_mpi_free(&s->ap); mbedtls_mpi_free(&s->aq);
        mbedtls_mpi_free(&s->bp); mbedtls_mpi_free(&s->bq);
        break;
    case 4:
        if (!s->public_exp.exp.scratch)
            TRY(manekey_experimental_crt_branch_init(&s->public_exp, &s->vi, &s->n, &s->e, s->e.MBEDTLS_PRIVATE(n)));
        /* One public-exponent bit per turn; budget is not a time bound. */
        rc = manekey_experimental_crt_branch_step(&s->public_exp, 1);
        if (rc <= 0) goto cleanup;
        TRY(mbedtls_mpi_copy(&s->vi, &s->public_exp.result));
        manekey_experimental_crt_branch_cancel(&s->public_exp);
        break;
    case 5:
        if (!s->multiply_pending_mod) {
            TRY(mbedtls_mpi_mul_mpi(&s->input, &s->input, &s->vi));
            s->multiply_pending_mod = 1;
            rc = 0; goto cleanup;
        }
        TRY(mbedtls_mpi_mod_mpi(&s->input, &s->input, &s->n));
        s->multiply_pending_mod = 0;
        mbedtls_mpi_free(&s->vi);
        break;
    case 6: case 7: {
        mbedtls_mpi *prime = s->phase == 6 ? &s->p : &s->q;
        mbedtls_mpi *exponent = s->phase == 6 ? &s->dp : &s->dq;
        TRY(mbedtls_mpi_sub_int(&t, prime, 1));
        TRY(mbedtls_mpi_fill_random(&r, 28, rng, ctx));
        TRY(mbedtls_mpi_mul_mpi(&t, &t, &r));
        TRY(mbedtls_mpi_add_mpi(exponent, exponent, &t));
        break;
    }
    case 8: {
        size_t bits = mbedtls_mpi_bitlen(&s->p) > mbedtls_mpi_bitlen(&s->q) ? mbedtls_mpi_bitlen(&s->p) : mbedtls_mpi_bitlen(&s->q);
        if (bits > SIZE_MAX - 225 - 8 * sizeof(mbedtls_mpi_uint)) { rc = -1; goto cleanup; }
        size_t limbs = (bits + 225 + 8 * sizeof(mbedtls_mpi_uint) - 1) / (8 * sizeof(mbedtls_mpi_uint));
        if (!s->crt_setup_branch) {
            TRY(manekey_experimental_crt_branch_init(&s->crt.branch[0], &s->input, &s->p, &s->dp, limbs));
            s->crt_setup_branch = 1;
            rc = 0; goto cleanup;
        }
        TRY(manekey_experimental_crt_branch_init(&s->crt.branch[1], &s->input, &s->q, &s->dq, limbs));
        s->crt.phase = 1;
        mbedtls_mpi_free(&s->dp); mbedtls_mpi_free(&s->dq);
        break;
    }
    }
    s->phase++;
    rc = s->phase == 9 ? 1 : 0;
cleanup:
    mbedtls_mpi_free(&g); mbedtls_mpi_free(&r); mbedtls_mpi_free(&t);
    if (rc < 0 && s) manekey_experimental_private_cancel(s);
    return rc;
}

int manekey_experimental_private_init(manekey_experimental_private *s,
    const mbedtls_mpi *input, const mbedtls_mpi *n, const mbedtls_mpi *e,
    const mbedtls_mpi *p, const mbedtls_mpi *q, const mbedtls_mpi *dp,
    const mbedtls_mpi *dq, const mbedtls_mpi *qp,
    int (*rng)(void *, unsigned char *, size_t), void *ctx)
{
    int rc = manekey_experimental_private_begin(s, input, n, e, p, q, dp, dq, qp);
    if (rc) return rc;
    do { rc = manekey_experimental_private_prepare(s, 256, rng, ctx); } while (rc == 0);
    return rc == 1 ? 0 : rc;
}

int manekey_experimental_private_step(manekey_experimental_private *s, size_t budget)
{
    if (!s || s->phase != 9 || !budget) return -1;
    int rc = manekey_experimental_crt_step(&s->crt, budget);
    if (rc < 0) manekey_experimental_private_cancel(s);
    else if (rc == 1) s->phase = 10;
    return rc;
}

int manekey_experimental_private_finish_step(manekey_experimental_private *s, size_t budget)
{
    int rc = -1;
    if (!s || !budget || s->phase < 10 || s->phase > 12) goto cleanup;
    if (s->phase == 10) {
        TRY(combine(&s->result, &s->crt.branch[0].result, &s->crt.branch[1].result,
                    &s->p, &s->q, &s->qp));
        manekey_experimental_crt_cancel(&s->crt);
    } else if (s->phase == 11) {
        if (!s->public_exp.exp.scratch)
            TRY(manekey_experimental_crt_branch_init(&s->public_exp, &s->result, &s->n, &s->e, s->e.MBEDTLS_PRIVATE(n)));
        rc = manekey_experimental_crt_branch_step(&s->public_exp, 1);
        if (rc <= 0) goto cleanup;
        if (mbedtls_mpi_cmp_mpi(&s->public_exp.result, &s->input)) { rc = -1; goto cleanup; }
        manekey_experimental_crt_branch_cancel(&s->public_exp);
    } else {
        if (!s->multiply_pending_mod) {
            TRY(mbedtls_mpi_mul_mpi(&s->result, &s->result, &s->vf));
            s->multiply_pending_mod = 1;
            rc = 0; goto cleanup;
        }
        TRY(mbedtls_mpi_mod_mpi(&s->result, &s->result, &s->n));
        s->multiply_pending_mod = 0;
    }
    s->phase++;
    rc = s->phase == 13 ? 1 : 0;
cleanup:
    if (rc < 0 && s) manekey_experimental_private_cancel(s);
    return rc;
}

int manekey_experimental_private_finish(manekey_experimental_private *s, mbedtls_mpi *out)
{
    int rc = -1;
    if (!s || !out) goto cleanup;
    while (s->phase >= 10 && s->phase <= 12) {
        rc = manekey_experimental_private_finish_step(s, 256);
        if (rc < 0) goto cleanup;
    }
    if (s->phase != 13) { rc = -1; goto cleanup; }
    rc = mbedtls_mpi_copy(out, &s->result);
cleanup:
    if (rc && out) mbedtls_mpi_free(out);
    if (s) manekey_experimental_private_cancel(s);
    return rc;
}
