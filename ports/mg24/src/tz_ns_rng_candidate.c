/* Non-secure PSA RNG bridge candidate. Secure attribution and source are not
 * established here. The caller owns output and serializes PSA/SDK activity. */
#include "tz_ns_rng_candidate.h"
#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>

enum { MAX_CHUNK = 256, UNBOUND = 0, BINDING = 1, READY = 2, ACTIVE = 3, FAILED = 4 };
static atomic_uint state;
static uint32_t (*secure_gateway)(uint32_t);
static struct manekey_mg24_tz_rng_request request;

int manekey_mg24_tz_ns_rng_bind(uint32_t (*gateway)(uint32_t)) {
    if (!gateway) return 0;
    unsigned expected = UNBOUND;
    if (!atomic_compare_exchange_strong_explicit(&state, &expected, BINDING,
                                                 memory_order_acquire, memory_order_relaxed)) return 0;
    secure_gateway = gateway;
    atomic_store_explicit(&state, READY, memory_order_release);
    return 1;
}

int manekey_mg24_random_fill(uint8_t *output, size_t length) {
    if ((!output && length) || (uintptr_t)output > UINT32_MAX || length > UINT32_MAX ||
        (length && (uint32_t)(uintptr_t)output > UINT32_MAX - (uint32_t)length) ||
        (uintptr_t)&request > UINT32_MAX) return -1;
    unsigned expected = READY;
    if (!atomic_compare_exchange_strong_explicit(&state, &expected, ACTIVE,
                                                 memory_order_acquire, memory_order_relaxed)) return -1;
    int result = 0;
    for (size_t offset = 0; offset < length;) {
        size_t n = length - offset;
        if (n > MAX_CHUNK) n = MAX_CHUNK;
        request.address = (uint32_t)(uintptr_t)output + (uint32_t)offset;
        request.length = (uint32_t)n;
        if (secure_gateway((uint32_t)(uintptr_t)&request) != 0) { result = -1; break; }
        offset += n;
    }
    request = (struct manekey_mg24_tz_rng_request){0};
    if (result) {
        volatile uint8_t *clear = output;
        for (size_t i = 0; i < length; ++i) clear[i] = 0;
    }
    atomic_store_explicit(&state, result ? FAILED : READY, memory_order_release);
    return result;
}
