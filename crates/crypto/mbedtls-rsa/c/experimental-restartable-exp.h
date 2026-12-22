/* Experimental internal API, not a production RSA implementation. */
#ifndef MANEKEY_RESTARTABLE_EXP_H
#define MANEKEY_RESTARTABLE_EXP_H

#include <stddef.h>
#include "mbedtls/bignum.h"

/* The state object and all arrays must remain valid and mutually disjoint
 * until finish/abort. Modulus and exponent must not change during the operation.
 * The state must not already own an active operation. base and result are in
 * Montgomery form. Modulus is odd and greater than one; base and rr are less
 * than modulus and rr is R^2 mod modulus for the given limb count. Scratch has
 * 6 * limbs + 1 limbs. Exponent is padded to a public, fixed exponent_limbs.
 * State, scratch and input arrays require exclusive trusted access, including
 * between steps; intermediate accumulator/selected values reveal secrets.
 * Completion and scheduling can reveal secret-dependent timing.
 * finish/abort may only be called after successful initialization. */
typedef struct {
    const mbedtls_mpi_uint *modulus, *exponent;
    mbedtls_mpi_uint *result, *scratch;
    size_t limbs, exponent_limbs, remaining;
    mbedtls_mpi_uint mm;
} manekey_restartable_exp;

int manekey_restartable_exp_init(manekey_restartable_exp *,
    mbedtls_mpi_uint *result, const mbedtls_mpi_uint *base,
    const mbedtls_mpi_uint *modulus, size_t limbs,
    const mbedtls_mpi_uint *exponent, size_t exponent_limbs,
    const mbedtls_mpi_uint *rr, mbedtls_mpi_uint *scratch, size_t scratch_limbs);
/* Returns 1 when complete, 0 when more work remains, -1 for invalid state.
 * budget counts exponent bits, not time; a Montgomery multiplication is atomic. */
int manekey_restartable_exp_step(manekey_restartable_exp *, size_t budget);
/* finish publishes a completed result; abort clears it. Both wipe scratch. */
int manekey_restartable_exp_finish(manekey_restartable_exp *);
void manekey_restartable_exp_abort(manekey_restartable_exp *);
#endif
