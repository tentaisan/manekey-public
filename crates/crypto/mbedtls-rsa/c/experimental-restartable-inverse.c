/* Adapted from Mbed TLS 3.6.7 library/bignum_core.c.
 * Copyright The Mbed TLS Contributors
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 * The loop is split across calls; no side-channel qualification is claimed. */
#ifndef MANEKEY_HOST_CRT_EXPERIMENT
#error "host or public-fixture QEMU experiment only"
#endif
#include <stdint.h>
#include <string.h>
#include "bignum_core.h"
#include "constant_time_internal.h"
#include "mbedtls/platform_util.h"
#include "experimental-restartable-inverse.h"

static void sub_mod(mbedtls_mpi_uint *out, const mbedtls_mpi_uint *a,
                    const mbedtls_mpi_uint *b, const mbedtls_mpi_uint *n, size_t limbs)
{
    mbedtls_mpi_uint borrow = mbedtls_mpi_core_sub(out, a, b, limbs);
    (void) mbedtls_mpi_core_add_if(out, n, limbs, (unsigned) borrow);
}

static void div2_mod_odd(mbedtls_mpi_uint *x, const mbedtls_mpi_uint *n, size_t limbs)
{
    unsigned odd = (unsigned) x[0] & 1;
    mbedtls_mpi_uint carry = mbedtls_mpi_core_add_if(x, n, limbs, odd);
    mbedtls_mpi_core_shift_r(x, limbs, 1);
    x[limbs - 1] |= carry << (8 * sizeof(mbedtls_mpi_uint) - 1);
}

#ifdef MANEKEY_INVERSE_TEST
void manekey_inverse_test_sub_mod(mbedtls_mpi_uint *out, const mbedtls_mpi_uint *a,
                                  const mbedtls_mpi_uint *b, const mbedtls_mpi_uint *n, size_t limbs)
{ sub_mod(out, a, b, n, limbs); }
void manekey_inverse_test_div2(mbedtls_mpi_uint *x, const mbedtls_mpi_uint *n, size_t limbs)
{ div2_mod_odd(x, n, limbs); }
#endif

void manekey_restartable_inverse_cancel(manekey_restartable_inverse *s)
{
    if (!s) return;
    mbedtls_mpi_free(&s->work);
    mbedtls_platform_zeroize(s, sizeof(*s));
}

int manekey_restartable_inverse_begin(manekey_restartable_inverse *s,
    const mbedtls_mpi *a, const mbedtls_mpi *n, size_t limbs)
{
    if (!s || s->limbs || !a || !n || a == n || !limbs ||
        limbs > SIZE_MAX / (7 * sizeof(mbedtls_mpi_uint)) ||
        limbs > SIZE_MAX / (2 * 8 * sizeof(mbedtls_mpi_uint)) ||
        a->MBEDTLS_PRIVATE(n) != limbs || n->MBEDTLS_PRIVATE(n) != limbs || !a->MBEDTLS_PRIVATE(p) || !n->MBEDTLS_PRIVATE(p) ||
        mbedtls_mpi_cmp_int(a, 0) < 0 || mbedtls_mpi_cmp_mpi(a, n) > 0 ||
        mbedtls_mpi_cmp_int(n, 1) <= 0 || !mbedtls_mpi_get_bit(n, 0)) return -1;
    mbedtls_mpi_init(&s->work);
    if (mbedtls_mpi_grow(&s->work, 7 * limbs) != 0) {
        manekey_restartable_inverse_cancel(s);
        return -1;
    }
    s->modulus = n; s->limbs = limbs;
    s->iterations = 2 * limbs * 8 * sizeof(mbedtls_mpi_uint);
    memcpy(s->work.MBEDTLS_PRIVATE(p), a->MBEDTLS_PRIVATE(p), limbs * sizeof(mbedtls_mpi_uint));
    memcpy(s->work.MBEDTLS_PRIVATE(p) + limbs, n->MBEDTLS_PRIVATE(p), limbs * sizeof(mbedtls_mpi_uint));
    s->work.MBEDTLS_PRIVATE(p)[6 * limbs] = 1;
    return 0;
}

int manekey_restartable_inverse_step(manekey_restartable_inverse *s, size_t budget)
{
    if (!s || !s->limbs || !budget || s->done >= s->iterations) return -1;
    size_t n = s->limbs, count = s->iterations - s->done;
    if (count > budget) count = budget;
    size_t bytes = n * sizeof(mbedtls_mpi_uint);
    mbedtls_mpi_uint *u = s->work.MBEDTLS_PRIVATE(p), *v = u + n, *d = v + n;
    mbedtls_mpi_uint *t1 = d + n, *t2 = t1 + n, *q = t2 + n, *r = q + n;
    const mbedtls_mpi_uint *modulus = s->modulus->MBEDTLS_PRIVATE(p);
    for (size_t i = 0; i < count; i++) {
        mbedtls_ct_condition_t u_odd = mbedtls_ct_bool(u[0] & 1);
        mbedtls_ct_condition_t v_odd = mbedtls_ct_bool(v[0] & 1);
        mbedtls_ct_condition_t both = mbedtls_ct_bool_and(u_odd, v_odd);
        mbedtls_ct_condition_t u_odd_v_even = mbedtls_ct_bool_and(u_odd, mbedtls_ct_bool_not(v_odd));
        (void) mbedtls_mpi_core_sub(d, v, u, n);
        memcpy(t1, d, bytes); mbedtls_mpi_core_cond_assign(t1, u, n, both);
        memcpy(t2, u, bytes); mbedtls_mpi_core_cond_assign(t2, v, n, u_odd_v_even);
        mbedtls_mpi_core_cond_assign(t2, d, n, both);
        mbedtls_mpi_core_shift_r(t2, n, 1);
        memcpy(u, t1, bytes); memcpy(v, t2, bytes);
        mbedtls_ct_condition_t swap = mbedtls_mpi_core_lt_ct(v, u, n);
        mbedtls_mpi_core_cond_swap(u, v, n, swap);
        sub_mod(d, q, r, modulus, n);
        memcpy(t1, d, bytes); mbedtls_mpi_core_cond_assign(t1, r, n, both);
        memcpy(t2, r, bytes); mbedtls_mpi_core_cond_assign(t2, q, n, u_odd_v_even);
        mbedtls_mpi_core_cond_assign(t2, d, n, both);
        div2_mod_odd(t2, modulus, n);
        memcpy(r, t1, bytes); memcpy(q, t2, bytes);
        mbedtls_mpi_core_cond_swap(r, q, n, swap);
    }
    s->done += count;
    return s->done == s->iterations;
}

int manekey_restartable_inverse_finish(manekey_restartable_inverse *s, mbedtls_mpi *g, mbedtls_mpi *inverse)
{
    int rc = -1;
    if (!s || !s->limbs || s->done != s->iterations || !g || !inverse ||
        g == inverse || g == s->modulus || inverse == s->modulus ||
        g == &s->work || inverse == &s->work) return -1;
    if (mbedtls_mpi_grow(g, s->limbs) != 0 || mbedtls_mpi_grow(inverse, s->limbs) != 0) goto cleanup;
    memset(g->MBEDTLS_PRIVATE(p), 0, g->MBEDTLS_PRIVATE(n) * sizeof(mbedtls_mpi_uint));
    memset(inverse->MBEDTLS_PRIVATE(p), 0, inverse->MBEDTLS_PRIVATE(n) * sizeof(mbedtls_mpi_uint));
    memcpy(g->MBEDTLS_PRIVATE(p), s->work.MBEDTLS_PRIVATE(p) + s->limbs, s->limbs * sizeof(mbedtls_mpi_uint));
    memcpy(inverse->MBEDTLS_PRIVATE(p), s->work.MBEDTLS_PRIVATE(p) + 5 * s->limbs, s->limbs * sizeof(mbedtls_mpi_uint));
    g->MBEDTLS_PRIVATE(s) = 1; inverse->MBEDTLS_PRIVATE(s) = 1; rc = 0;
cleanup:
    if (rc) { if (g) mbedtls_mpi_free(g); if (inverse && inverse != g) mbedtls_mpi_free(inverse); }
    if (s) manekey_restartable_inverse_cancel(s);
    return rc;
}
