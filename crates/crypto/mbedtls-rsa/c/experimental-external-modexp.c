/* The platform callback is experimental. Mbed TLS retains RSA blinding,
 * input checks and post-operation verification; failures propagate to it. */
#include "mbedtls/bignum.h"
#include "mbedtls/platform_util.h"
#include <stdint.h>
#include <string.h>

/* Fixed-width little-endian operands; callback returns zero only on success. */
extern int manekey_external_modexp(const uint8_t *, const uint8_t *,
                                   const uint8_t *, const uint8_t *, uint8_t *, size_t);

int mbedtls_mpi_exp_mod(mbedtls_mpi *X, const mbedtls_mpi *A,
                        const mbedtls_mpi *E, const mbedtls_mpi *N,
                        mbedtls_mpi *prec_RR)
{
    enum { WIDTH = 512 };
    uint8_t a[WIDTH], e[WIDTH], n[WIDTH], rr[WIDTH], result[WIDTH];
    mbedtls_mpi reduced, r_squared;
    size_t width;
    int ret = MBEDTLS_ERR_MPI_BAD_INPUT_DATA;
    (void) prec_RR; /* Cached RR can have a different Montgomery width. */
    mbedtls_mpi_init(&reduced);
    mbedtls_mpi_init(&r_squared);
    if (mbedtls_mpi_cmp_int(N, 1) <= 0 || mbedtls_mpi_get_bit(N, 0) != 1 ||
        mbedtls_mpi_cmp_int(E, 0) < 0 || mbedtls_mpi_bitlen(N) > WIDTH * 8 ||
        mbedtls_mpi_bitlen(E) > WIDTH * 8) goto cleanup;
    /* Leave 224 bits for Mbed TLS's exponent blinding. Selection must not
     * vary with the random blinded exponent; reject unexpected overflow. */
#if defined(MANEKEY_EXTERNAL_MAX_2048)
    /* CRT exponents fit this width; reject oversized blinded exponents. */
    if (mbedtls_mpi_bitlen(N) > 2048) goto cleanup;
    width = 256;
#else
    width = mbedtls_mpi_bitlen(N) <= 1824 ? 256 : 512;
#endif
    if (mbedtls_mpi_bitlen(E) > width * 8) goto cleanup;
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&reduced, A, N));
    MBEDTLS_MPI_CHK(mbedtls_mpi_lset(&r_squared, 1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_shift_l(&r_squared, width * 16));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&r_squared, &r_squared, N));
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary_le(&reduced, a, width));
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary_le(E, e, width));
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary_le(N, n, width));
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary_le(&r_squared, rr, width));
    if (manekey_external_modexp(a, e, n, rr, result, width) != 0) {
        ret = MBEDTLS_ERR_MPI_NOT_ACCEPTABLE;
        goto cleanup;
    }
    MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary_le(X, result, width));
cleanup:
    mbedtls_mpi_free(&reduced);
    mbedtls_mpi_free(&r_squared);
    mbedtls_platform_zeroize(a, sizeof(a));
    mbedtls_platform_zeroize(e, sizeof(e));
    mbedtls_platform_zeroize(n, sizeof(n));
    mbedtls_platform_zeroize(rr, sizeof(rr));
    mbedtls_platform_zeroize(result, sizeof(result));
    return ret;
}
