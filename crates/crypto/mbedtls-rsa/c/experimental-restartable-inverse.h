/* SPDX-License-Identifier: Apache-2.0 */
#ifndef MANEKEY_EXPERIMENTAL_RESTARTABLE_INVERSE_H
#define MANEKEY_EXPERIMENTAL_RESTARTABLE_INVERSE_H
#include <stddef.h>
#include "mbedtls/bignum.h"

typedef struct {
    mbedtls_mpi work;
    const mbedtls_mpi *modulus;
    size_t limbs, iterations, done;
} manekey_restartable_inverse;

/* A and N are distinct, nonnegative, A <= N, N odd and > 1. Width is public;
 * A and N must already have exactly width limbs. N is borrowed and must remain
 * alive and unchanged until finish or cancel; A is copied during begin. */
int manekey_restartable_inverse_begin(manekey_restartable_inverse *,
    const mbedtls_mpi *, const mbedtls_mpi *, size_t);
/* Fixed count, independent of the operand values. No intermediate output. */
int manekey_restartable_inverse_step(manekey_restartable_inverse *, size_t);
/* Only after all iterations; outputs must be separate from each other, the
 * state and its borrowed modulus. Returns GCD and inverse, then wipes state. */
int manekey_restartable_inverse_finish(manekey_restartable_inverse *, mbedtls_mpi *, mbedtls_mpi *);
void manekey_restartable_inverse_cancel(manekey_restartable_inverse *);
#endif
