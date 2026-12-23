/* Offline PSA adapter. No NSC is installed by this file. */
#include <stddef.h>
#include <stdint.h>
#include "psa/crypto.h"

extern int32_t manekey_mg24_tz_irk(uint32_t descriptor);
typedef struct { uint32_t operation, input, output, actual; } irk_wire;
_Static_assert(sizeof(irk_wire) == 16, "IRK wire ABI");
static int disjoint(const void *a, size_t an, const void *b, size_t bn) {
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return a && b && x <= UINTPTR_MAX - an && y <= UINTPTR_MAX - bn &&
           (x + an <= y || y + bn <= x);
}
static int address(const void *p, uint32_t *out) {
    uintptr_t n = (uintptr_t)p;
    if (n > UINT32_MAX) return 0;
    *out = (uint32_t)n; return 1;
}
static void clear(uint8_t *p, size_t n) {
    volatile uint8_t *v = p;
    for (size_t i = 0; i < n; ++i) v[i] = 0;
}
static int local_irk(const psa_key_attributes_t *a) {
    return a && psa_get_key_id(a) == 0x40037 && psa_get_key_type(a) == PSA_KEY_TYPE_AES &&
        psa_get_key_bits(a) == 128 && psa_get_key_lifetime(a) == 0x101 &&
        psa_get_key_usage_flags(a) == (PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_EXPORT) &&
        psa_get_key_algorithm(a) == PSA_ALG_ECB_NO_PADDING;
}
psa_status_t __wrap_sli_se_opaque_driver_init(void) {
    irk_wire call = {2, 0, 0, 0}; uint32_t descriptor;
    if (!address(&call, &descriptor)) return PSA_ERROR_NOT_SUPPORTED;
    int32_t status = manekey_mg24_tz_irk(descriptor);
    call = (irk_wire){0};
    return status;
}
psa_status_t __wrap_sli_se_opaque_generate_key(const psa_key_attributes_t *attributes,
    uint8_t *output, size_t capacity, size_t *output_length) {
    if (!attributes || !output || !output_length || capacity != 60 ||
        !disjoint(attributes, sizeof(*attributes), output, 60) ||
        !disjoint(attributes, sizeof(*attributes), output_length, sizeof(*output_length)) ||
        !disjoint(output, 60, output_length, sizeof(*output_length))) return PSA_ERROR_INVALID_ARGUMENT;
    *output_length = 0;
    if (!local_irk(attributes)) return PSA_ERROR_NOT_SUPPORTED;
    clear(output, 60);
    uint32_t out, result, descriptor, actual = 0; irk_wire call;
    if (!address(output, &out) || !address(&actual, &result) || !address(&call, &descriptor))
        return PSA_ERROR_NOT_SUPPORTED;
    call = (irk_wire){0, 0, out, result};
    int32_t status = manekey_mg24_tz_irk(descriptor);
    call = (irk_wire){0};
    if (status != PSA_SUCCESS || actual != 60) {
        clear(output, 60);
        return status != PSA_SUCCESS ? status : PSA_ERROR_HARDWARE_FAILURE;
    }
    *output_length = actual; return PSA_SUCCESS;
}
psa_status_t __wrap_sli_se_opaque_export_key(const psa_key_attributes_t *attributes,
    const uint8_t *wrapped, size_t wrapped_len, uint8_t *output, size_t capacity,
    size_t *output_length) {
    if (!attributes || !wrapped || !output || !output_length || wrapped_len != 60 || capacity < 16 ||
        !disjoint(attributes, sizeof(*attributes), output, 16) ||
        !disjoint(attributes, sizeof(*attributes), output_length, sizeof(*output_length)) ||
        !disjoint(wrapped, 60, output, 16) || !disjoint(wrapped, 60, output_length, sizeof(*output_length)) ||
        !disjoint(output, 16, output_length, sizeof(*output_length))) return PSA_ERROR_INVALID_ARGUMENT;
    *output_length = 0;
    if (!local_irk(attributes)) return PSA_ERROR_NOT_SUPPORTED;
    clear(output, 16);
    uint32_t input, out, result, descriptor, actual = 0; irk_wire call;
    if (!address(wrapped, &input) || !address(output, &out) || !address(&actual, &result) ||
        !address(&call, &descriptor)) return PSA_ERROR_NOT_SUPPORTED;
    call = (irk_wire){1, input, out, result};
    int32_t status = manekey_mg24_tz_irk(descriptor);
    call = (irk_wire){0};
    if (status != PSA_SUCCESS || actual != 16) {
        clear(output, 16);
        return status != PSA_SUCCESS ? status : PSA_ERROR_HARDWARE_FAILURE;
    }
    *output_length = actual; return PSA_SUCCESS;
}
