/* SPDX-License-Identifier: Apache-2.0
 * Experimental restartable Miller-Rabin, based on Mbed TLS 3.6.7's
 * Apache-2.0 bignum implementation. Not production qualified. */
#include <stdint.h>
#include <string.h>
#include "bignum_core.h"
#include "mbedtls/platform_util.h"
#include "experimental-restartable-prime.h"

enum { SAMPLE = 1, CONVERT, START_EXP, EXP, CHECK, SQUARE };

void manekey_restartable_prime_cancel(manekey_restartable_prime *s)
{
    if (!s) return;
    if (s->exp.scratch) manekey_restartable_exp_abort(&s->exp);
    mbedtls_mpi_free(&s->scratch); mbedtls_mpi_free(&s->minus_one);
    mbedtls_mpi_free(&s->one); mbedtls_mpi_free(&s->x);
    mbedtls_mpi_free(&s->a); mbedtls_mpi_free(&s->rr);
    mbedtls_mpi_free(&s->d); mbedtls_mpi_free(&s->w);
    mbedtls_mpi_free(&s->n);
    mbedtls_platform_zeroize(s, sizeof(*s));
}

int manekey_restartable_prime_init(manekey_restartable_prime *s,
    const mbedtls_mpi *candidate, size_t rounds,
    int (*rng)(void *, unsigned char *, size_t), void *rng_ctx)
{
    int rc = MBEDTLS_ERR_MPI_BAD_INPUT_DATA;
    size_t n;
    mbedtls_mpi_uint mm;
    if (!s) return rc;
    if (s->phase) return rc;
    if (!candidate || !rng || !rounds || candidate->s != 1 ||
        !candidate->p || !candidate->n || !candidate->p[candidate->n - 1] ||
        !(candidate->p[0] & 1) || mbedtls_mpi_cmp_int(candidate, 2) <= 0)
        goto fail;
    n = candidate->n;
    if (n > (SIZE_MAX / sizeof(mbedtls_mpi_uint) - 1) / 6 ||
        n > SIZE_MAX / (8 * sizeof(mbedtls_mpi_uint))) goto fail;
    mbedtls_mpi_init(&s->n); mbedtls_mpi_init(&s->w);
    mbedtls_mpi_init(&s->d); mbedtls_mpi_init(&s->rr);
    mbedtls_mpi_init(&s->a); mbedtls_mpi_init(&s->x);
    mbedtls_mpi_init(&s->one); mbedtls_mpi_init(&s->minus_one);
    mbedtls_mpi_init(&s->scratch);
    s->limbs = n; s->rounds = rounds; s->rng = rng; s->rng_ctx = rng_ctx;
#define TRY(expr) do { if ((rc = (expr)) != 0) goto fail; } while (0)
    TRY(mbedtls_mpi_copy(&s->n, candidate));
    TRY(mbedtls_mpi_sub_int(&s->w, &s->n, 1));
    s->twos = mbedtls_mpi_lsb(&s->w);
    TRY(mbedtls_mpi_copy(&s->d, &s->w));
    TRY(mbedtls_mpi_shift_r(&s->d, s->twos));
    TRY(mbedtls_mpi_grow(&s->d, n));
    TRY(mbedtls_mpi_core_get_mont_r2_unsafe(&s->rr, &s->n));
    TRY(mbedtls_mpi_grow(&s->rr, n));
    TRY(mbedtls_mpi_grow(&s->a, n));
    TRY(mbedtls_mpi_grow(&s->x, n));
    TRY(mbedtls_mpi_grow(&s->one, n));
    TRY(mbedtls_mpi_grow(&s->minus_one, n));
    TRY(mbedtls_mpi_grow(&s->scratch, 6 * n + 1));
    TRY(mbedtls_mpi_lset(&s->one, 1));
    mm = mbedtls_mpi_core_montmul_init(s->n.p);
    mbedtls_mpi_core_to_mont_rep(s->one.p, s->one.p, s->n.p, n, mm,
                                 s->rr.p, s->scratch.p);
    mbedtls_mpi_core_to_mont_rep(s->minus_one.p, s->w.p, s->n.p, n, mm,
                                 s->rr.p, s->scratch.p);
    mbedtls_platform_zeroize(s->scratch.p, s->scratch.n * sizeof(*s->scratch.p));
    s->phase = SAMPLE;
    return 0;
fail:
    manekey_restartable_prime_cancel(s);
    return rc;
#undef TRY
}

static int terminal(manekey_restartable_prime *s, int result)
{
    manekey_restartable_prime_cancel(s);
    return result;
}

static int next_round(manekey_restartable_prime *s)
{
    if (++s->completed == s->rounds) return terminal(s, 1);
    s->attempts = 0;
    s->phase = SAMPLE;
    return 0;
}

int manekey_restartable_prime_step(manekey_restartable_prime *s)
{
    size_t j, k, bits = 8 * sizeof(mbedtls_mpi_uint);
    mbedtls_mpi_uint mm;
    int rc;
    if (!s) return MBEDTLS_ERR_MPI_BAD_INPUT_DATA;
    switch (s->phase) {
    case SAMPLE:
        rc = mbedtls_mpi_fill_random(&s->a, s->limbs * sizeof(mbedtls_mpi_uint),
                                     s->rng, s->rng_ctx);
        if (rc != 0) return terminal(s, rc < 0 ? rc : MBEDTLS_ERR_MPI_BAD_INPUT_DATA);
        j = mbedtls_mpi_bitlen(&s->a); k = mbedtls_mpi_bitlen(&s->w);
        if (j > k)
            s->a.p[s->a.n - 1] &= ((mbedtls_mpi_uint) 1 <<
                                    (k - (s->a.n - 1) * bits - 1)) - 1;
        if (s->attempts++ > 30) return terminal(s, MANEKEY_RESTARTABLE_PRIME_SAMPLING_EXHAUSTED);
        if (mbedtls_mpi_cmp_mpi(&s->a, &s->w) < 0 &&
            mbedtls_mpi_cmp_int(&s->a, 1) > 0) s->phase = CONVERT;
        return 0;
    case CONVERT:
        mm = mbedtls_mpi_core_montmul_init(s->n.p);
        mbedtls_mpi_core_to_mont_rep(s->a.p, s->a.p, s->n.p, s->limbs,
                                     mm, s->rr.p, s->scratch.p);
        s->phase = START_EXP;
        return 0;
    case START_EXP:
        rc = manekey_restartable_exp_init(&s->exp, s->x.p, s->a.p, s->n.p,
            s->limbs, s->d.p, s->limbs, s->rr.p, s->scratch.p, s->scratch.n);
        if (rc != 0) return terminal(s, MBEDTLS_ERR_MPI_BAD_INPUT_DATA);
        s->phase = EXP;
        return 0;
    case EXP:
        rc = manekey_restartable_exp_step(&s->exp, 1);
        if (rc < 0) return terminal(s, MBEDTLS_ERR_MPI_BAD_INPUT_DATA);
        if (rc == 1) {
            if (manekey_restartable_exp_finish(&s->exp) != 0)
                return terminal(s, MBEDTLS_ERR_MPI_BAD_INPUT_DATA);
            s->phase = CHECK;
        }
        return 0;
    case CHECK:
        if (mbedtls_mpi_cmp_mpi(&s->x, &s->one) == 0 ||
            mbedtls_mpi_cmp_mpi(&s->x, &s->minus_one) == 0) return next_round(s);
        s->square = 1;
        if (s->square >= s->twos) return terminal(s, 2);
        s->phase = SQUARE;
        return 0;
    case SQUARE:
        mm = mbedtls_mpi_core_montmul_init(s->n.p);
        mbedtls_mpi_core_montmul(s->x.p, s->x.p, s->x.p, s->limbs,
                                 s->n.p, s->limbs, mm, s->scratch.p);
        if (mbedtls_mpi_cmp_mpi(&s->x, &s->minus_one) == 0) return next_round(s);
        if (mbedtls_mpi_cmp_mpi(&s->x, &s->one) == 0 || ++s->square >= s->twos)
            return terminal(s, 2);
        return 0;
    default:
        return terminal(s, MBEDTLS_ERR_MPI_BAD_INPUT_DATA);
    }
}
