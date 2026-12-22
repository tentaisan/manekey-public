/* Host-only experiment. This is NOT a private RSA operation.
 * The caller must supply already blinded input and independently blinded CRT
 * exponents. CRT recombination, fault checking and unblinding are absent.
 * Never publish either branch or connect this experiment to a product.
 * All state and inputs require exclusive trusted access between steps. */
#ifndef MANEKEY_EXPERIMENTAL_RESTARTABLE_CRT_H
#define MANEKEY_EXPERIMENTAL_RESTARTABLE_CRT_H
#include "experimental-restartable-exp.h"

typedef struct {
    mbedtls_mpi n, e, rr, base, result, scratch;
    manekey_restartable_exp exp;
} manekey_experimental_crt_branch;

typedef struct {
    manekey_experimental_crt_branch branch[2];
    unsigned phase;
} manekey_experimental_crt;

/* Independent exponentiation: zero-initialize and exclusively own the branch.
 * init copies its inputs, requires an odd modulus > 2 and a nonnegative
 * exponent fitting the public fixed exponent_limbs, and wipes on failure.
 * Initialization and Montgomery conversions are synchronous. */
int manekey_experimental_crt_branch_init(manekey_experimental_crt_branch *,
    const mbedtls_mpi *, const mbedtls_mpi *, const mbedtls_mpi *, size_t);
/* Each step processes at most budget exponent bits. Returns 0 pending,
 * 1 complete, negative on error. Only after 1, branch.result holds the result;
 * copy it before cancel. A completed branch cannot be stepped again. */
int manekey_experimental_crt_branch_step(manekey_experimental_crt_branch *, size_t);
/* Wipes all owned state, including partial and completed results. Call on
 * cancellation, error, or after copying a completed result. */
void manekey_experimental_crt_branch_cancel(manekey_experimental_crt_branch *);

/* Zero-initialize state before init. exponent_limbs is a public fixed bound;
 * both blinded exponents must fit. All initialization and non-exponent MPI
 * operations are synchronous and may have secret-dependent timing. */
int manekey_experimental_crt_init(manekey_experimental_crt *s,
    const mbedtls_mpi *input, const mbedtls_mpi *p, const mbedtls_mpi *q,
    const mbedtls_mpi *dp_blind, const mbedtls_mpi *dq_blind,
    size_t exponent_limbs);
/* 0: pending, 1: both branches complete. Invalid arguments return negative
 * without changing state; an internal step error wipes state.
 * Each call processes at most budget exponent bits in one branch. */
int manekey_experimental_crt_step(manekey_experimental_crt *s, size_t budget);
/* Results are internal MPI values available only after step returns 1.
 * Wipe them with cancel after the caller completes its protected processing. */
void manekey_experimental_crt_cancel(manekey_experimental_crt *s);
#endif
