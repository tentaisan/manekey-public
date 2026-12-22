#ifndef MANEKEY_MG24_COMPOSITE_TZ_BLE_H
#define MANEKEY_MG24_COMPOSITE_TZ_BLE_H
#include "ble_event.h"
#include "ble_runtime.h"
#include "ble_deadline.h"

/* Offline Secure-side candidate; the caller exclusively owns the SDK,
 * storage scope, physical-UP resources and this adapter for its lifetime. */
struct manekey_mg24_tz_ble {
    struct manekey_mg24_ble_runtime *runtime;
    manekey_mg24_scope_executor execute;
    void *scope_owner;
    struct manekey_mg24_event pending_event;
    struct manekey_mg24_ble_turn turn;
    struct manekey_mg24_ble_deadline deadline;
    int pending, fault;
};

/* Returns one coherent, checked Secure clock sample; never accesses NS input. */
int manekey_mg24_tz_ble_clock_sample(uint64_t *ticks, uint32_t *cycles, uint32_t *frequency);

/* One-time binding of a zero-initialized owner. Caller retains all objects. */
uint32_t manekey_mg24_tz_ble_init(struct manekey_mg24_tz_ble *owner,
    struct manekey_mg24_ble_runtime *runtime, manekey_mg24_scope_executor execute,
    void *scope_owner);

/* 0 = no event; 1 = Secure-handled; 2 = forwarded; 0x21 = fault.
 * Call only while the Secure event slot is reserved before SDK consumption. */
uint32_t manekey_mg24_tz_ble_source(void *context, struct manekey_mg24_event *event,
    uint8_t *payload, size_t capacity, struct manekey_mg24_gatt_handles *handles);
/* result: 0 = write accepted, 1 = write rejected, 2 = non-write handled. */
uint32_t manekey_mg24_tz_ble_finish(void *context, const struct manekey_mg24_event *event,
    uint32_t result);
/* 0 = copied by SDK, 1 = known unqueued backpressure, 0x21 = fault. */
uint32_t manekey_mg24_tz_ble_send(void *context, const uint8_t *bytes, size_t length);
#endif
