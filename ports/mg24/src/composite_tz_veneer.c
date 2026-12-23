/* Offline-only candidate; no SAU/ESAU configuration or deployment approval. */
#ifndef MANEKEY_MG24_TZ_OFFLINE_CANDIDATE
#error "MG24 TrustZone veneers require explicit offline selection"
#endif
#include "composite_tz_veneer.h"
#include <stdatomic.h>
#include <stddef.h>

#if   defined(__ARM_FEATURE_CMSE) && (__ARM_FEATURE_CMSE & 1)
#define NS_ENTRY __attribute__((cmse_nonsecure_entry, used))
#else
#error "Secure veneers require an Arm CMSE compilation"
#endif

/* `BUSY` matches trusted_boundary::status::BUSY. */
enum { UNBOUND, BINDING, BOUND, BUSY = 6 };
static atomic_uint state;
static const void *bound_owner;
static manekey_mg24_tz_callback bound_ctap, bound_apdu, bound_event, bound_pump, bound_notify, bound_uart;
static manekey_mg24_tz_receipt_callback bound_receipt;
static manekey_mg24_tz_clock_callback bound_clock;

#ifdef MANEKEY_MG24_TZ_NS_PSKEY_CANDIDATE
/* Candidate only: this lock serializes this entry, not DMA or other gateways. */
static atomic_uint pskey_state;
static const void *pskey_owner;
static manekey_mg24_tz_callback pskey_callback;
static atomic_uint rng_state;
static const void *rng_owner;
static manekey_mg24_tz_callback rng_callback;
static atomic_uint completion_state;
static const void *completion_owner;
static manekey_mg24_tz_callback completion_callback;
int manekey_mg24_tz_bind_pskey(const void *owner, manekey_mg24_tz_callback callback) {
    if (owner == NULL || callback == NULL) return 0;
    unsigned expected = UNBOUND;
    if (!atomic_compare_exchange_strong_explicit(&pskey_state, &expected, BINDING,
                                                 memory_order_acquire, memory_order_relaxed)) return 0;
    pskey_owner = owner;
    pskey_callback = callback;
    atomic_store_explicit(&pskey_state, BOUND, memory_order_release);
    return 1;
}
NS_ENTRY uint32_t manekey_mg24_tz_pskey(uint32_t descriptor) {
    unsigned expected = BOUND;
    if (!atomic_compare_exchange_strong_explicit(&pskey_state, &expected, BUSY,
                                                  memory_order_acquire, memory_order_relaxed)) return 2;
    uint32_t result = pskey_callback(pskey_owner, descriptor);
    atomic_store_explicit(&pskey_state, BOUND, memory_order_release);
    return result;
}
int manekey_mg24_tz_bind_rng(const void *owner, manekey_mg24_tz_callback callback) {
    if (owner == NULL || callback == NULL) return 0;
    unsigned expected = UNBOUND;
    if (!atomic_compare_exchange_strong_explicit(&rng_state, &expected, BINDING,
                                                 memory_order_acquire, memory_order_relaxed)) return 0;
    rng_owner = owner;
    rng_callback = callback;
    atomic_store_explicit(&rng_state, BOUND, memory_order_release);
    return 1;
}
NS_ENTRY uint32_t manekey_mg24_tz_rng(uint32_t descriptor) {
    unsigned expected = BOUND;
    if (!atomic_compare_exchange_strong_explicit(&rng_state, &expected, BUSY,
                                                  memory_order_acquire, memory_order_relaxed)) return 1;
    uint32_t result = rng_callback(rng_owner, descriptor);
    atomic_store_explicit(&rng_state, BOUND, memory_order_release);
    return result;
}
int manekey_mg24_tz_bind_completion(const void *owner, manekey_mg24_tz_callback callback) {
    if (owner == NULL || callback == NULL) return 0;
    unsigned expected = UNBOUND;
    if (!atomic_compare_exchange_strong_explicit(&completion_state, &expected, BINDING,
                                                 memory_order_acquire, memory_order_relaxed)) return 0;
    completion_owner = owner;
    completion_callback = callback;
    atomic_store_explicit(&completion_state, BOUND, memory_order_release);
    return 1;
}
NS_ENTRY uint32_t manekey_mg24_tz_completion(void) {
    unsigned expected = BOUND;
    if (!atomic_compare_exchange_strong_explicit(&completion_state, &expected, BUSY,
                                                  memory_order_acquire, memory_order_relaxed)) return 0;
    uint32_t result = completion_callback(completion_owner, 0);
    atomic_store_explicit(&completion_state, BOUND, memory_order_release);
    return result == 1 ? 1 : 0;
}
#endif

#ifdef MANEKEY_MG24_TZ_NS_ITS_CANDIDATE
/* Trial-only serialization for this entry. Shared storage, NS/DMA ownership,
 * callbacks and fault-time cleanup remain independent runtime obligations. */
static atomic_uint its_state;
static const void *its_owner;
static manekey_mg24_tz_its_callback its_callback;
int manekey_mg24_tz_bind_its(const void *owner, manekey_mg24_tz_its_callback callback) {
    if (!owner || !callback) return 0;
    unsigned expected = UNBOUND;
    if (!atomic_compare_exchange_strong_explicit(&its_state, &expected, BINDING,
                                                 memory_order_acquire, memory_order_relaxed)) return 0;
    its_owner = owner;
    its_callback = callback;
    atomic_store_explicit(&its_state, BOUND, memory_order_release);
    return 1;
}
NS_ENTRY int32_t manekey_mg24_tz_its(uint32_t descriptor) {
    unsigned expected = BOUND;
    if (!atomic_compare_exchange_strong_explicit(&its_state, &expected, BUSY,
                                                  memory_order_acquire, memory_order_relaxed)) return -146;
    int32_t result = its_callback(its_owner, descriptor);
    atomic_store_explicit(&its_state, BOUND, memory_order_release);
    return result;
}
#endif

#ifdef MANEKEY_MG24_TZ_NS_BOND_IMPORT_CANDIDATE
/* Candidate only; does not serialize against ITS, CTAP, radio or DMA. */
static atomic_uint bond_import_state;
static const void *bond_import_owner;
static manekey_mg24_tz_bond_import_callback bond_import_callback;
int manekey_mg24_tz_bind_bond_import(const void *owner, manekey_mg24_tz_bond_import_callback callback) {
    if (!owner || !callback) return 0;
    unsigned expected = UNBOUND;
    if (!atomic_compare_exchange_strong_explicit(&bond_import_state, &expected, BINDING,
                                                 memory_order_acquire, memory_order_relaxed)) return 0;
    bond_import_owner = owner;
    bond_import_callback = callback;
    atomic_store_explicit(&bond_import_state, BOUND, memory_order_release);
    return 1;
}
NS_ENTRY int32_t manekey_mg24_tz_bond_import(uint32_t descriptor) {
    unsigned expected = BOUND;
    if (!atomic_compare_exchange_strong_explicit(&bond_import_state, &expected, BUSY,
                                                  memory_order_acquire, memory_order_relaxed)) return -146;
    int32_t result = bond_import_callback(bond_import_owner, descriptor);
    atomic_store_explicit(&bond_import_state, BOUND, memory_order_release);
    return result;
}
/* Per-entry lock only: cross-entry and HSE/ITS/DMA exclusion remain open. */
static atomic_uint bond_ecb_state;
static const void *bond_ecb_owner;
static manekey_mg24_tz_bond_import_callback bond_ecb_callback;
int manekey_mg24_tz_bind_bond_ecb(const void *owner, manekey_mg24_tz_bond_import_callback callback) {
    if (!owner || !callback) return 0;
    unsigned expected = UNBOUND;
    if (!atomic_compare_exchange_strong_explicit(&bond_ecb_state, &expected, BINDING,
                                                 memory_order_acquire, memory_order_relaxed)) return 0;
    bond_ecb_owner = owner; bond_ecb_callback = callback;
    atomic_store_explicit(&bond_ecb_state, BOUND, memory_order_release); return 1;
}
NS_ENTRY int32_t manekey_mg24_tz_bond_ecb(uint32_t descriptor) {
    unsigned expected = BOUND;
    if (!atomic_compare_exchange_strong_explicit(&bond_ecb_state, &expected, BUSY,
                                                  memory_order_acquire, memory_order_relaxed)) return -146;
    int32_t result = bond_ecb_callback(bond_ecb_owner, descriptor);
    atomic_store_explicit(&bond_ecb_state, BOUND, memory_order_release); return result;
}

#endif

#ifdef MANEKEY_MG24_TZ_NS_IRK_CANDIDATE
/* Per-entry protection only. It does not serialize ITS, HSE or DMA. */
static atomic_uint irk_state;
static const void *irk_owner;
static manekey_mg24_tz_irk_callback irk_callback;
int manekey_mg24_tz_bind_irk(const void *owner, manekey_mg24_tz_irk_callback callback) {
    if (!owner || !callback) return 0;
    unsigned expected = UNBOUND;
    if (!atomic_compare_exchange_strong_explicit(&irk_state, &expected, BINDING,
                                                  memory_order_acquire, memory_order_relaxed)) return 0;
    irk_owner = owner; irk_callback = callback;
    atomic_store_explicit(&irk_state, BOUND, memory_order_release); return 1;
}
NS_ENTRY int32_t manekey_mg24_tz_irk(uint32_t descriptor) {
    unsigned expected = BOUND;
    if (!atomic_compare_exchange_strong_explicit(&irk_state, &expected, BUSY,
                                                  memory_order_acquire, memory_order_relaxed)) return -146;
    int32_t result = irk_callback(irk_owner, descriptor);
    atomic_store_explicit(&irk_state, BOUND, memory_order_release); return result;
}
#endif

int manekey_mg24_tz_bind(const void *owner, manekey_mg24_tz_callback ctap,
                         manekey_mg24_tz_callback apdu, manekey_mg24_tz_callback event,
                         manekey_mg24_tz_callback pump, manekey_mg24_tz_callback notify, manekey_mg24_tz_callback uart,
                         manekey_mg24_tz_clock_callback clock, manekey_mg24_tz_receipt_callback receipt) {
    if (owner == NULL || ctap == NULL || apdu == NULL || event == NULL || pump == NULL || notify == NULL || uart == NULL || clock == NULL || receipt == NULL) return 0;
    unsigned expected = UNBOUND;
    if (!atomic_compare_exchange_strong_explicit(&state, &expected, BINDING,
                                                  memory_order_acquire, memory_order_relaxed)) return 0;
    bound_owner = owner;
    bound_ctap = ctap;
    bound_apdu = apdu;
    bound_event = event;
    bound_pump = pump;
    bound_notify = notify;
    bound_uart = uart;
    bound_clock = clock;
    bound_receipt = receipt;
    atomic_store_explicit(&state, BOUND, memory_order_release);
    return 1;
}

/* Platform implementation must validate attribution, vectors and ownership. */
extern void manekey_mg24_tz_start_nonsecure(void);
_Noreturn void manekey_mg24_tz_publish(const void *owner, manekey_mg24_tz_callback ctap,
                                        manekey_mg24_tz_callback apdu, manekey_mg24_tz_callback event,
                                        manekey_mg24_tz_callback pump, manekey_mg24_tz_callback notify, manekey_mg24_tz_callback uart,
                                        manekey_mg24_tz_clock_callback clock, manekey_mg24_tz_receipt_callback receipt) {
    if (manekey_mg24_tz_bind(owner, ctap, apdu, event, pump, notify, uart, clock, receipt)) manekey_mg24_tz_start_nonsecure();
#if defined(__arm__)
    __asm volatile ("cpsid i" ::: "memory");
#endif
    for (;;) {
#if defined(__arm__)
        __asm volatile ("wfe" ::: "memory");
#endif
    }
}

NS_ENTRY uint32_t manekey_mg24_tz_ctap(uint32_t descriptor) {
    if (atomic_load_explicit(&state, memory_order_acquire) != BOUND) return BUSY;
    return bound_ctap(bound_owner, descriptor);
}

NS_ENTRY uint32_t manekey_mg24_tz_apdu(uint32_t descriptor) {
    if (atomic_load_explicit(&state, memory_order_acquire) != BOUND) return BUSY;
    return bound_apdu(bound_owner, descriptor);
}

NS_ENTRY uint32_t manekey_mg24_tz_ble_event(uint32_t destination) {
    if (atomic_load_explicit(&state, memory_order_acquire) != BOUND) return BUSY;
    return bound_event(bound_owner, destination);
}

NS_ENTRY uint32_t manekey_mg24_tz_ble_pump(void) {
    if (atomic_load_explicit(&state, memory_order_acquire) != BOUND) return BUSY;
    return bound_pump(bound_owner, 0);
}

NS_ENTRY uint32_t manekey_mg24_tz_ble_notify(uint32_t descriptor) {
    if (atomic_load_explicit(&state, memory_order_acquire) != BOUND) return BUSY;
    return bound_notify(bound_owner, descriptor);
}

NS_ENTRY uint32_t manekey_mg24_tz_uart(uint32_t command) {
    if (atomic_load_explicit(&state, memory_order_acquire) != BOUND) return 0x102;
    return bound_uart(bound_owner, command);
}

NS_ENTRY uint64_t manekey_mg24_tz_clock(void) {
    if (atomic_load_explicit(&state, memory_order_acquire) != BOUND) return UINT64_MAX;
    return bound_clock(bound_owner);
}

NS_ENTRY uint32_t manekey_mg24_tz_ble_receipt(uint32_t generation, uint32_t low,
                                               uint32_t high, uint32_t result) {
    if (atomic_load_explicit(&state, memory_order_acquire) != BOUND) return BUSY;
    return bound_receipt(bound_owner, generation, low, high, result);
}
