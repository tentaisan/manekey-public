#ifndef MANEKEY_MG24_TZ_NS_BLE_STARTUP_H
#define MANEKEY_MG24_TZ_NS_BLE_STARTUP_H
#include "tz_pskey_ns_candidate.h"
#include "tz_ns_rng_candidate.h"
#include "composite_tz_ble.h"

/* Offline candidate. Retain this object, the runtime and scope for the entire
 * SDK lifetime. Failure may retain the PS-key binding; do not reuse or drop. */
struct manekey_mg24_tz_ns_ble_startup {
    manekey_mg24_tz_pskey_ns pskey;
    manekey_pskey_owner callbacks;
    struct manekey_mg24_tz_ble ble;
    uint8_t entropy_check;
    unsigned state;
};

/* This prepares storage and the BLE adapter only; it does not start the radio.
 * Caller must separately admit TrustZone, IRQ, SDK, DMA and Flash ownership. */
int manekey_mg24_tz_ns_ble_prepare(struct manekey_mg24_tz_ns_ble_startup *state,
    uint32_t (*gateway)(uint32_t), uint32_t (*rng_gateway)(uint32_t),
    struct manekey_mg24_ble_runtime *runtime,
    manekey_mg24_scope_executor execute, void *scope_owner);
/* One retained board instance. Getter never exposes an unprepared owner. */
int manekey_mg24_tz_ns_ble_prepare_global(uint32_t (*gateway)(uint32_t),
    uint32_t (*rng_gateway)(uint32_t), struct manekey_mg24_ble_runtime *runtime,
    manekey_mg24_scope_executor execute, void *scope_owner);
void *manekey_mg24_tz_ns_ble_owner(void);
#ifdef MANEKEY_MG24_TZ_NS_LOCAL_BOOT
/* Offline-only board composition. No hardware ownership is established. */
int manekey_mg24_tz_ns_ble_boot(uint32_t (*gateway)(uint32_t),
    uint32_t (*rng_gateway)(uint32_t), manekey_mg24_scope_executor execute,
    void *scope_owner);
#endif
#endif
