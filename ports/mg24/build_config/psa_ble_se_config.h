/* Select the Gecko Secure Engine driver and persistent PSA storage. */
#include "psa_ble_config.h"
#define MBEDTLS_PSA_CRYPTO_STORAGE_C
#define MBEDTLS_PSA_CRYPTO_DRIVERS
#include "sli_mbedtls_omnipresent.h"
#include "sli_psa_acceleration.h"
