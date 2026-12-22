/* Offline trial adapter only. Rejects unobserved opaque operations rather than
 * changing their location or silently falling back to a different driver. */
#include <stddef.h>
#include <stdint.h>
#include "psa/crypto.h"
#if defined(__arm__)
#include "sli_se_opaque_types.h"
_Static_assert(sizeof(sli_se_opaque_wrapped_key_context_t) + 16 == 60, "pinned AES wrapped context size");
#endif
extern int32_t manekey_mg24_tz_bond_import(uint32_t descriptor);
typedef struct { uint32_t id, usage, input, output, actual; } bond_wire;
_Static_assert(sizeof(bond_wire) == 20, "bond wire ABI");
static int address(const void *p, uint32_t *out) {
    uintptr_t n = (uintptr_t)p;
    if (n > UINT32_MAX) return 0;
    *out = (uint32_t)n; return 1;
}
static int disjoint(const void *a, size_t an, const void *b, size_t bn) {
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (!a || !b || x > UINTPTR_MAX - an || y > UINTPTR_MAX - bn) return 0;
    return x + an <= y || y + bn <= x;
}
psa_status_t __wrap_sli_se_opaque_import_key(const psa_key_attributes_t *attributes,
    const uint8_t *data, size_t data_length, uint8_t *key_buffer,
    size_t key_buffer_size, size_t *key_buffer_length, size_t *bits) {
    if (!attributes || !data || !key_buffer || !key_buffer_length || !bits ||
        data_length != 16 || key_buffer_size != 60 ||
        !disjoint(attributes, sizeof(*attributes), key_buffer, 60) ||
        !disjoint(attributes, sizeof(*attributes), key_buffer_length, sizeof(*key_buffer_length)) ||
        !disjoint(attributes, sizeof(*attributes), bits, sizeof(*bits)) ||
        !disjoint(data, 16, key_buffer, 60) ||
        !disjoint(data, 16, key_buffer_length, sizeof(*key_buffer_length)) ||
        !disjoint(data, 16, bits, sizeof(*bits)) ||
        !disjoint(key_buffer, 60, key_buffer_length, sizeof(*key_buffer_length)) ||
        !disjoint(key_buffer, 60, bits, sizeof(*bits)) ||
        !disjoint(key_buffer_length, sizeof(*key_buffer_length), bits, sizeof(*bits)))
        return PSA_ERROR_INVALID_ARGUMENT;
    *key_buffer_length = 0; *bits = 0;
    uint32_t id = psa_get_key_id(attributes), usage = psa_get_key_usage_flags(attributes);
    if ((id != 0x48000 && id != 0x48003) || psa_get_key_type(attributes) != PSA_KEY_TYPE_AES ||
        psa_get_key_bits(attributes) != 128 || psa_get_key_lifetime(attributes) != 0x101 ||
        psa_get_key_algorithm(attributes) != PSA_ALG_ECB_NO_PADDING ||
        (usage != PSA_KEY_USAGE_ENCRYPT && usage != (PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_EXPORT)))
        return PSA_ERROR_NOT_SUPPORTED;
    uint32_t in, out, result, desc;
    uint32_t actual = 0;
    bond_wire call;
    if (!address(data, &in) || !address(key_buffer, &out) || !address(&actual, &result) ||
        !address(&call, &desc)) return PSA_ERROR_NOT_SUPPORTED;
    call = (bond_wire){id, usage, in, out, result};
    int32_t status = manekey_mg24_tz_bond_import(desc);
    call = (bond_wire){0};
    if (status != PSA_SUCCESS) return status;
    if (actual != 60) return PSA_ERROR_HARDWARE_FAILURE;
    *key_buffer_length = actual; *bits = 128;
    return PSA_SUCCESS;
}

extern int32_t manekey_mg24_tz_bond_ecb(uint32_t descriptor);
typedef struct { uint32_t id, usage, wrapped, input, output, actual; } bond_ecb_wire;
_Static_assert(sizeof(bond_ecb_wire) == 24, "bond ECB wire ABI");
psa_status_t __wrap_sli_se_opaque_cipher_encrypt(const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size, psa_algorithm_t alg,
    const uint8_t *iv, size_t iv_length, const uint8_t *input, size_t input_length,
    uint8_t *output, size_t output_size, size_t *output_length) {
    if (!attributes || !key_buffer || !input || !output || !output_length ||
        key_buffer_size != 60 || input_length != 16 || output_size < 16 ||
        iv_length != 0 ||
        !disjoint(attributes, sizeof(*attributes), output, 16) ||
        !disjoint(attributes, sizeof(*attributes), output_length, sizeof(*output_length)) ||
        !disjoint(key_buffer, 60, input, 16) || !disjoint(key_buffer, 60, output, 16) ||
        !disjoint(key_buffer, 60, output_length, sizeof(*output_length)) ||
        !disjoint(input, 16, output, 16) || !disjoint(input, 16, output_length, sizeof(*output_length)) ||
        !disjoint(output, 16, output_length, sizeof(*output_length))) return PSA_ERROR_INVALID_ARGUMENT;
    (void)iv; /* An absent IV is represented by length zero. */
    *output_length = 0;
    uint32_t id = psa_get_key_id(attributes), usage = psa_get_key_usage_flags(attributes);
    if ((id != 0x48000 && id != 0x48003) || psa_get_key_type(attributes) != PSA_KEY_TYPE_AES ||
        psa_get_key_bits(attributes) != 128 || psa_get_key_lifetime(attributes) != 0x101 ||
        psa_get_key_algorithm(attributes) != PSA_ALG_ECB_NO_PADDING || alg != PSA_ALG_ECB_NO_PADDING ||
        (usage != PSA_KEY_USAGE_ENCRYPT && usage != (PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_EXPORT)))
        return PSA_ERROR_NOT_SUPPORTED;
    uint32_t wrapped, in, out, result, descriptor, actual = 0;
    bond_ecb_wire call;
    if (!address(key_buffer, &wrapped) || !address(input, &in) || !address(output, &out) ||
        !address(&actual, &result) || !address(&call, &descriptor)) return PSA_ERROR_NOT_SUPPORTED;
    call = (bond_ecb_wire){id, usage, wrapped, in, out, result};
    int32_t status = manekey_mg24_tz_bond_ecb(descriptor);
    call = (bond_ecb_wire){0};
    if (status != PSA_SUCCESS) return status;
    if (actual != 16) return PSA_ERROR_HARDWARE_FAILURE;
    *output_length = actual;
    return PSA_SUCCESS;
}
