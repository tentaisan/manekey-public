#ifndef MANEKEY_MBEDTLS_RSA_CONFIG_H
#define MANEKEY_MBEDTLS_RSA_CONFIG_H
#include <stddef.h>
#include <stdio.h>
void *manekey_mbed_calloc(size_t count, size_t size);
void manekey_mbed_free(void *pointer);
#define MBEDTLS_PLATFORM_C
#define MBEDTLS_PLATFORM_MEMORY
#define MBEDTLS_PLATFORM_NO_STD_FUNCTIONS
#define MBEDTLS_PLATFORM_CALLOC_MACRO manekey_mbed_calloc
#define MBEDTLS_PLATFORM_FREE_MACRO manekey_mbed_free
#define MBEDTLS_PLATFORM_SNPRINTF_MACRO snprintf
#define MBEDTLS_HAVE_ASM
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_RSA_C
#define MBEDTLS_GENPRIME
#define MBEDTLS_PKCS1_V15
#define MBEDTLS_PKCS1_V21
#define MBEDTLS_MD_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_OID_C
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_PK_WRITE_C
#define MBEDTLS_MPI_MAX_SIZE 384
#endif
