/* Host-only research prototype. Never connect to a product: synchronous MPI
 * operations, scheduling and secret state have not been side-channel qualified.
 * No padding, key validation, fault resistance or timing guarantee is claimed.
 * Keep all state and key material exclusively trusted until cancel/finish. */
#ifndef MANEKEY_EXPERIMENTAL_RESTARTABLE_PRIVATE_H
#define MANEKEY_EXPERIMENTAL_RESTARTABLE_PRIVATE_H
#include "experimental-restartable-crt.h"
#include "experimental-restartable-inverse.h"

typedef struct {
    manekey_experimental_crt crt;
    manekey_experimental_crt_branch public_exp;
    manekey_restartable_inverse inverse;
    mbedtls_mpi n, e, p, q, qp, input, vf;
    mbedtls_mpi dp, dq, ap, aq, bp, bq, vi, result;
    unsigned phase, inverse_failure, crt_setup_branch, multiply_pending_mod;
} manekey_experimental_private;

/* State must be zero initialized; parameters must be a validated RSA CRT key.
 * RNG is mandatory. No output is released until finish verifies the result. */
int manekey_experimental_private_init(manekey_experimental_private *,
    const mbedtls_mpi *, const mbedtls_mpi *, const mbedtls_mpi *,
    const mbedtls_mpi *, const mbedtls_mpi *, const mbedtls_mpi *,
    const mbedtls_mpi *, const mbedtls_mpi *,
    int (*)(void *, unsigned char *, size_t), void *);
/* begin copies inputs; prepare advances one stage and never retains rng/ctx. */
int manekey_experimental_private_begin(manekey_experimental_private *,
    const mbedtls_mpi *, const mbedtls_mpi *, const mbedtls_mpi *,
    const mbedtls_mpi *, const mbedtls_mpi *, const mbedtls_mpi *,
    const mbedtls_mpi *, const mbedtls_mpi *);
/* Returns 0 while preparing, 1 when ready, negative on error. Inversion uses
 * at most min(budget, 256) iterations; public exponentiation uses one bit.
 * CRT branch initialization takes separate calls, but each individual branch
 * initialization and individual MPI operations remain synchronous and may leak
 * timing information. Blinding multiplication and reduction use separate calls. */
int manekey_experimental_private_prepare(manekey_experimental_private *,
    size_t, int (*)(void *, unsigned char *, size_t), void *);
int manekey_experimental_private_step(manekey_experimental_private *, size_t);
/* At most one completion stage per call; fault-check exponentiation uses one bit.
 * Unblinding multiplication and reduction use separate calls; each is synchronous
 * and may leak timing information.
 * Returns 0 pending, 1 ready, negative on failure. */
int manekey_experimental_private_finish_step(manekey_experimental_private *, size_t);
/* Output must be a separate initialized MPI. On error it is cleared. */
int manekey_experimental_private_finish(manekey_experimental_private *, mbedtls_mpi *);
void manekey_experimental_private_cancel(manekey_experimental_private *);
#endif
