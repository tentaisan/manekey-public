/* SPDX-License-Identifier: Apache-2.0
 * Unintegrated host-only experiment, using Mbed TLS 3.6.7 internals. */
#ifndef MANEKEY_HOST_CRT_EXPERIMENT
#error "CRT branch experiment requires an explicit host-only test build"
#endif
#include <stdint.h>
#include <string.h>
#include "bignum_core.h"
#include "mbedtls/platform_util.h"
#include "experimental-restartable-crt.h"

void manekey_experimental_crt_branch_cancel(manekey_experimental_crt_branch *b)
{
    if (!b) return;
    if (b->exp.scratch) manekey_restartable_exp_abort(&b->exp);
    mbedtls_mpi_free(&b->scratch); mbedtls_mpi_free(&b->result);
    mbedtls_mpi_free(&b->base); mbedtls_mpi_free(&b->rr);
    mbedtls_mpi_free(&b->e); mbedtls_mpi_free(&b->n);
    mbedtls_platform_zeroize(b, sizeof(*b));
}

void manekey_experimental_crt_cancel(manekey_experimental_crt *s)
{
    if (!s) return;
    for (size_t i = 0; i < 2; i++) {
        manekey_experimental_crt_branch_cancel(&s->branch[i]);
    }
    mbedtls_platform_zeroize(s, sizeof(*s));
}

int manekey_experimental_crt_branch_init(manekey_experimental_crt_branch *b, const mbedtls_mpi *input,
                   const mbedtls_mpi *n, const mbedtls_mpi *e, size_t e_limbs)
{
    int rc;
    if (!b || !input || !n || !e || !e_limbs || b->n.p || b->exp.scratch ||
        e_limbs > SIZE_MAX / (8 * sizeof(mbedtls_mpi_uint)) ||
        mbedtls_mpi_cmp_int(n, 2) <= 0 || !(n->p[0] & 1) ||
        mbedtls_mpi_cmp_int(e, 0) < 0 || mbedtls_mpi_bitlen(e) > e_limbs * 8 * sizeof(mbedtls_mpi_uint)) return -1;
    mbedtls_mpi_init(&b->n); mbedtls_mpi_init(&b->e);
    mbedtls_mpi_init(&b->rr); mbedtls_mpi_init(&b->base);
    mbedtls_mpi_init(&b->result); mbedtls_mpi_init(&b->scratch);
#define TRY(x) do { if ((rc = (x)) != 0) goto cleanup; } while (0)
    TRY(mbedtls_mpi_copy(&b->n, n));
    size_t limbs = b->n.n;
    if (limbs > (SIZE_MAX / sizeof(mbedtls_mpi_uint) - 1) / 6) { rc = -1; goto cleanup; }
    TRY(mbedtls_mpi_copy(&b->e, e));
    TRY(mbedtls_mpi_grow(&b->e, e_limbs));
    TRY(mbedtls_mpi_mod_mpi(&b->base, input, &b->n));
    TRY(mbedtls_mpi_grow(&b->base, b->n.n));
    TRY(mbedtls_mpi_core_get_mont_r2_unsafe(&b->rr, &b->n));
    TRY(mbedtls_mpi_grow(&b->rr, b->n.n));
    TRY(mbedtls_mpi_grow(&b->result, b->n.n));
    TRY(mbedtls_mpi_grow(&b->scratch, 6 * b->n.n + 1));
    mbedtls_mpi_core_to_mont_rep(b->base.p, b->base.p, b->n.p, b->n.n,
        mbedtls_mpi_core_montmul_init(b->n.p), b->rr.p, b->scratch.p);
    TRY(manekey_restartable_exp_init(&b->exp, b->result.p, b->base.p,
        b->n.p, b->n.n, b->e.p, e_limbs, b->rr.p, b->scratch.p, b->scratch.n));
#undef TRY
    return 0;
cleanup:
    manekey_experimental_crt_branch_cancel(b);
    return rc;
}

int manekey_experimental_crt_init(manekey_experimental_crt *s,
    const mbedtls_mpi *input, const mbedtls_mpi *p, const mbedtls_mpi *q,
    const mbedtls_mpi *dp, const mbedtls_mpi *dq, size_t e_limbs)
{
    int rc;
    if (!s || !input || !p || !q || !dp || !dq || !e_limbs || s->phase ||
        e_limbs > SIZE_MAX / (8 * sizeof(mbedtls_mpi_uint))) return -1;
    s->phase = 1;
    rc = manekey_experimental_crt_branch_init(&s->branch[0], input, p, dp, e_limbs);
    if (!rc) rc = manekey_experimental_crt_branch_init(&s->branch[1], input, q, dq, e_limbs);
    if (rc) manekey_experimental_crt_cancel(s);
    return rc;
}

int manekey_experimental_crt_branch_step(manekey_experimental_crt_branch *b, size_t budget)
{
    if (!b || !budget || !b->exp.scratch) return -1;
    int rc = manekey_restartable_exp_step(&b->exp, budget);
    if (rc < 0) return rc;
    if (!rc) return 0;
    if (manekey_restartable_exp_finish(&b->exp) != 0) return -1;
    mbedtls_mpi_core_from_mont_rep(b->result.p, b->result.p, b->n.p, b->n.n,
        mbedtls_mpi_core_montmul_init(b->n.p), b->scratch.p);
    return 1;
}

int manekey_experimental_crt_step(manekey_experimental_crt *s, size_t budget)
{
    if (!s || !budget || s->phase < 1 || s->phase > 2) return -1;
    int rc = manekey_experimental_crt_branch_step(&s->branch[s->phase - 1], budget);
    if (rc < 0) { manekey_experimental_crt_cancel(s); return rc; }
    if (!rc) return 0;
    s->phase++;
    return s->phase == 3;
}
