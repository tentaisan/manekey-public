/* SPDX-License-Identifier: Apache-2.0
 * Experimental 1-bit fixed-window Montgomery exponentiation using the
 * Apache-2.0 Mbed TLS 3.6.7 internal bignum API. */
#include <stdint.h>
#include <string.h>
#include "bignum_core.h"
#include "constant_time_internal.h"
#include "mbedtls/platform_util.h"
#include "experimental-restartable-exp.h"

typedef struct { uintptr_t start; size_t len; } memory_range;
static int overlaps(memory_range a, memory_range b)
{
    return a.start <= b.start ? b.start - a.start < a.len : a.start - b.start < b.len;
}

int manekey_restartable_exp_init(manekey_restartable_exp *s,
    mbedtls_mpi_uint *result, const mbedtls_mpi_uint *base,
    const mbedtls_mpi_uint *modulus, size_t limbs,
    const mbedtls_mpi_uint *exponent, size_t exponent_limbs,
    const mbedtls_mpi_uint *rr, mbedtls_mpi_uint *scratch, size_t scratch_limbs)
{
    if (!s || !result || !base || !modulus || !exponent || !rr || !scratch ||
        limbs == 0 || exponent_limbs == 0 || !(modulus[0] & 1) ||
        limbs > (SIZE_MAX / sizeof(*scratch) - 1) / 6 || scratch_limbs < 6 * limbs + 1 ||
        exponent_limbs > SIZE_MAX / (8 * sizeof(mbedtls_mpi_uint))) return -1;
    const size_t bytes = limbs * sizeof(*scratch);
    memory_range ranges[] = {
        { (uintptr_t) s, sizeof(*s) }, { (uintptr_t) result, bytes },
        { (uintptr_t) base, bytes }, { (uintptr_t) modulus, bytes },
        { (uintptr_t) exponent, exponent_limbs * sizeof(*exponent) },
        { (uintptr_t) rr, bytes }, { (uintptr_t) scratch, (6 * limbs + 1) * sizeof(*scratch) },
    };
    for (size_t i = 0; i < sizeof(ranges) / sizeof(ranges[0]); i++) {
        if (ranges[i].start > UINTPTR_MAX - (ranges[i].len - 1)) return -1;
        for (size_t j = 0; j < i; j++) if (overlaps(ranges[i], ranges[j])) return -1;
    }
    memset(s, 0, sizeof(*s));
    s->modulus = modulus; s->exponent = exponent; s->result = result;
    s->scratch = scratch; s->limbs = limbs; s->exponent_limbs = exponent_limbs;
    s->remaining = exponent_limbs * 8 * sizeof(mbedtls_mpi_uint);
    s->mm = mbedtls_mpi_core_montmul_init(modulus);
    memset(scratch, 0, (6 * limbs + 1) * sizeof(*scratch));
    scratch[0] = 1;
    mbedtls_mpi_core_montmul(scratch, scratch, rr, limbs, modulus, limbs,
                             s->mm, scratch + 4 * limbs);
    memcpy(scratch + limbs, base, limbs * sizeof(*base));
    memcpy(scratch + 3 * limbs, scratch, bytes);
    memset(result, 0, bytes);
    return 0;
}

int manekey_restartable_exp_step(manekey_restartable_exp *s, size_t budget)
{
    if (!s || !s->scratch || !s->result || !budget) return -1;
    const size_t n = s->limbs, bits = 8 * sizeof(mbedtls_mpi_uint);
    mbedtls_mpi_uint *selected = s->scratch + 2 * n;
    mbedtls_mpi_uint *accumulator = s->scratch + 3 * n;
    mbedtls_mpi_uint *tmp = s->scratch + 4 * n;
    while (s->remaining && budget--) {
        size_t pos = --s->remaining;
        mbedtls_mpi_uint bit = (s->exponent[pos / bits] >> (pos % bits)) & 1;
        mbedtls_mpi_core_montmul(accumulator, accumulator, accumulator, n,
                                 s->modulus, n, s->mm, tmp);
        memcpy(selected, s->scratch, n * sizeof(*selected));
        mbedtls_mpi_core_cond_assign(selected, s->scratch + n, n, mbedtls_ct_bool(bit));
        mbedtls_mpi_core_montmul(accumulator, accumulator, selected, n,
                                 s->modulus, n, s->mm, tmp);
    }
    return s->remaining == 0;
}

int manekey_restartable_exp_finish(manekey_restartable_exp *s)
{
    if (!s || !s->scratch || s->remaining) return -1;
    memcpy(s->result, s->scratch + 3 * s->limbs, s->limbs * sizeof(*s->result));
    mbedtls_platform_zeroize(s->scratch, (6 * s->limbs + 1) * sizeof(*s->scratch));
    mbedtls_platform_zeroize(s, sizeof(*s));
    return 0;
}

void manekey_restartable_exp_abort(manekey_restartable_exp *s)
{
    if (!s) return;
    if (s->scratch) mbedtls_platform_zeroize(s->scratch, (6 * s->limbs + 1) * sizeof(*s->scratch));
    if (s->result) mbedtls_platform_zeroize(s->result, s->limbs * sizeof(*s->result));
    mbedtls_platform_zeroize(s, sizeof(*s));
}
