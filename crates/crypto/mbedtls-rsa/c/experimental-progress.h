#ifndef MANEKEY_EXPERIMENTAL_PROGRESS_H
#define MANEKEY_EXPERIMENTAL_PROGRESS_H

#include <mbedtls/bignum.h>
#include <mbedtls/rsa.h>

/* Private to the experimental adapter; not an assigned Mbed TLS error code. */
#define MANEKEY_MPI_ERR_CANCELLED (-0x7f00)

/* Synchronous internal APIs: callback and RNG must not unwind or reenter with
 * the same RSA context, MPI objects, buffers or callback context. The caller
 * must exclude concurrent access and interrupts using those objects until the
 * operation returns. No guard is provided. Separate, independently owned
 * contexts may be nested only when the allocator and callbacks permit it. */
int manekey_mpi_core_exp_mod_progress(mbedtls_mpi_uint *, const mbedtls_mpi_uint *,
    const mbedtls_mpi_uint *, size_t, const mbedtls_mpi_uint *, size_t,
    const mbedtls_mpi_uint *, mbedtls_mpi_uint *, int (*)(void *), void *);

/* On cancellation, X is zeroized; prec_RR remains owned by the caller.
 * Other error paths have the same behavior as mbedtls_mpi_exp_mod. */
int mbedtls_mpi_exp_mod_progress(mbedtls_mpi *, const mbedtls_mpi *,
    const mbedtls_mpi *, const mbedtls_mpi *, mbedtls_mpi *, int (*)(void *), void *);

/* The input remains caller-owned. Cancellation is distinct from composite;
 * callbacks occur only during Miller-Rabin exponentiation, with no time bound. */
int mbedtls_mpi_is_prime_ext_progress(const mbedtls_mpi *, int,
    int (*)(void *, unsigned char *, size_t), void *, int (*)(void *), void *);

/* Only secret exponentiation is instrumented. Cancellation clears output;
 * the caller owns and must eventually free the RSA context and input. Reusing
 * the same RSA context from a callback can change its cached blinding values
 * during the outer operation and is prohibited, even on the same thread. */
int manekey_mbedtls_rsa_private_progress(mbedtls_rsa_context *,
    int (*)(void *, unsigned char *, size_t), void *, const unsigned char *,
    unsigned char *, int (*)(void *), void *);

int manekey_rsa_v15_sign_progress(mbedtls_rsa_context *,
    int (*)(void *, unsigned char *, size_t), void *, mbedtls_md_type_t,
    unsigned int, const unsigned char *, unsigned char *, int (*)(void *), void *);
int manekey_rsa_v15_decrypt_progress(mbedtls_rsa_context *,
    int (*)(void *, unsigned char *, size_t), void *, size_t *, const unsigned char *,
    unsigned char *, size_t, int (*)(void *), void *);
int manekey_rsa_pss_sign_progress(mbedtls_rsa_context *,
    int (*)(void *, unsigned char *, size_t), void *, mbedtls_md_type_t,
    unsigned int, const unsigned char *, int, unsigned char *, int (*)(void *), void *);

#endif
