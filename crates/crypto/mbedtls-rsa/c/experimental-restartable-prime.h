/* Experimental internal API for Mbed TLS 3.6.7; not production qualified. */
#ifndef MANEKEY_RESTARTABLE_PRIME_H
#define MANEKEY_RESTARTABLE_PRIME_H

#include "mbedtls/bignum.h"
#include "experimental-restartable-exp.h"

typedef struct {
    mbedtls_mpi n, w, d, rr, a, x, one, minus_one, scratch;
    manekey_restartable_exp exp;
    int (*rng)(void *, unsigned char *, size_t);
    void *rng_ctx;
    size_t limbs, twos, square, rounds, completed, attempts;
    int phase;
} manekey_restartable_prime;

#define MANEKEY_RESTARTABLE_PRIME_SAMPLING_EXHAUSTED 3

/* Caller owns the state and must zero-initialize it before init. Do not copy,
 * inspect, modify, or share it while active. Candidate must be positive, odd,
 * > 2, and have no leading zero allocated limbs. The caller has already done
 * the small-prime filter. rounds must be positive; it has the same meaning as
 * in mbedtls_mpi_is_prime_ext. The candidate is copied. rng and rng_ctx must
 * remain valid until completion/cancel and must provide cryptographic entropy.
 * The RNG returns zero on success and a negative error on failure.
 * Init returns 0 or a negative Mbed TLS error, and cleans up on failure.
 * Call cancel before reinitializing an active state. */
int manekey_restartable_prime_init(manekey_restartable_prime *state,
    const mbedtls_mpi *candidate, size_t rounds,
    int (*rng)(void *, unsigned char *, size_t), void *rng_ctx);

/* One call performs at most one sampling attempt, one exponent bit (two
 * Montgomery multiplications), or one other Montgomery multiplication.
 * Returns 0 for more work, 1 for probable prime, 2 for composite,
 * MANEKEY_RESTARTABLE_PRIME_SAMPLING_EXHAUSTED for rejected witness sampling,
 * or a negative error. Terminal results and errors wipe/free all owned state.
 * Sampling has Mbed TLS 3.6.7's 32-attempt limit and distribution.
 * Init, allocation, RNG, cleanup and each multiplication have no time bound.
 * Comparisons, rejection, round completion and scheduling are variable-time
 * and can reveal candidate-dependent information. Protect the whole state,
 * timing and RNG context; this API makes no production or constant-time claim. */
int manekey_restartable_prime_step(manekey_restartable_prime *state);
/* Safe on a zeroed, active, or already completed state. */
void manekey_restartable_prime_cancel(manekey_restartable_prime *state);
#endif
