#ifndef MANEKEY_MG24_BLE_RUNTIME_H
#define MANEKEY_MG24_BLE_RUNTIME_H
#include <stdbool.h>
#include <stdint.h>
#include "sl_bt_api.h"
#include "ble_gatt.h"
enum manekey_mg24_ble_phase {
    MG24_BLE_OFF, MG24_BLE_STARTING, MG24_BLE_ADVERTISING,
    MG24_BLE_CONNECTED, MG24_BLE_RESTARTING, MG24_BLE_FAILED
};
/* Public diagnostic identifiers only; never include peer data or key bytes. */
enum manekey_mg24_ble_operation {
    MG24_OP_NONE, MG24_OP_STACK_INIT, MG24_OP_STACK_START, MG24_OP_RUN,
    MG24_OP_POP, MG24_OP_EVENT, MG24_OP_SM_CONFIGURE, MG24_OP_BONDABLE,
    MG24_OP_GATT_REGISTER, MG24_OP_AD_CREATE, MG24_OP_AD_ENCODE,
    MG24_OP_AD_DATA, MG24_OP_SCAN_DATA, MG24_OP_AD_TIMING, MG24_OP_AD_START,
    MG24_OP_SECURITY, MG24_OP_CLOSE
};
struct manekey_mg24_ble_runtime {
    enum manekey_mg24_ble_phase phase;
    sl_status_t error;
    uint32_t last_operation, last_event;
    uint32_t generation;
    uint8_t advertiser, connection;
    bool has_advertiser, security_closing;
    sl_status_t (*register_gatt)(struct manekey_mg24_gatt_handles *);
    struct manekey_mg24_gatt_handles gatt;
    /* Synchronously fills two disjoint 31-byte buffers; retains no pointers. */
    sl_status_t (*advertising_data)(uint8_t *, size_t *, uint8_t *, size_t *);
};
/* Caller exclusively owns SDK, initialized clocks/IRQ/PSA and seed, and an
 * event buffer. No IRQ calls or concurrent SDK users. No Flash owner installed.
 * Init is once per SDK lifetime; zeroing this struct does not reset the SDK. */
sl_status_t manekey_mg24_ble_start(struct manekey_mg24_ble_runtime *runtime);
/* One SDK run + at most one event. Forwarded events are not authorization.
 * On connection/closure generation changes; caller must invalidate requests.
 * FAILED requires explicit hardware/runtime recovery, never implicit restart. */
sl_status_t manekey_mg24_ble_poll(struct manekey_mg24_ble_runtime *runtime,
                               sl_bt_msg_t *event, bool *available);
#if defined(MANEKEY_MG24_RTOS_CANDIDATE)
/* The RTOS owns stack startup and event retrieval. Serialize these calls with
 * all runtime access; forward a closure before resuming advertising. */
sl_status_t manekey_mg24_ble_rtos_prepare(struct manekey_mg24_ble_runtime *runtime);
sl_status_t manekey_mg24_ble_rtos_event(struct manekey_mg24_ble_runtime *runtime,
    sl_bt_msg_t *event, bool *available);
sl_status_t manekey_mg24_ble_rtos_resume_advertising(struct manekey_mg24_ble_runtime *runtime);
#endif
/* Trusted synchronous scope executor: admit first, invoke operation exactly once,
 * independently complete storage/restore IRQs/close admission/resume, then return.
 * It must not retry, retain pointers or start a nested SDK scope. A nonzero
 * result invalidates the runtime; unknown completion must retain all owners.
 * This interface supplies no default implementation or Flash safety proof. */
typedef sl_status_t (*manekey_mg24_scoped_operation)(void *);
typedef sl_status_t (*manekey_mg24_scope_executor)(void *, manekey_mg24_scoped_operation, void *);
/* Single exclusive SDK Thread only; not a hardware completion certificate. */
uint32_t manekey_mg24_ble_scope_outside_sdk(void);
/* Boot/restart advertising commands run on the following unpaused turn, with
 * no storage admission. Providers must deny any unexpected persistent write.
 * SDK run/event/security handling remains inside the completed executor scope. */
sl_status_t manekey_mg24_ble_poll_scoped(struct manekey_mg24_ble_runtime *runtime,
    sl_bt_msg_t *event, bool *available, manekey_mg24_scope_executor execute, void *owner);
#endif
