/* SDK-version-specific ABI; the platform supplies the sole Rust RNG owner. */
#include <psa/crypto.h>
#include <mbedtls/platform_util.h>

/* Must fill completely on success; no raw driver or fallback lives here.
 * Caller composition serializes its owner and guarantees bounded source reads.
 * The buffer is valid, writable and exclusive for size bytes during this call.
 */
extern int manekey_mg24_random_fill(uint8_t *output, size_t size);

psa_status_t mbedtls_psa_external_get_random(
    mbedtls_psa_external_random_context_t *context, uint8_t *output,
    size_t size, size_t *length)
{
    if (length == NULL) return PSA_ERROR_INVALID_ARGUMENT;
    *length = 0;
    if (context == NULL || (size != 0 && output == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (size == 0) return PSA_SUCCESS;
    if (manekey_mg24_random_fill(output, size) != 0) {
        mbedtls_platform_zeroize(output, size);
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    }
    *length = size;
    return PSA_SUCCESS;
}
