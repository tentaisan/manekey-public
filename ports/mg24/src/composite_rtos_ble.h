#ifndef MANEKEY_MG24_COMPOSITE_RTOS_BLE_H
#define MANEKEY_MG24_COMPOSITE_RTOS_BLE_H
#include "ble_runtime.h"
#include "composite_rtos.h"

/* The SDK event task retains this binding and all pointed-to owners. */
struct manekey_mg24_rtos_ble {
    struct manekey_mg24_rtos_worker *worker;
    struct manekey_mg24_ble_runtime *runtime;
    void *table;
    atomic_bool sdk_started;
};

/* available is the number of valid bytes in event. This function is only for
 * the SDK event task; it never calls sl_bt_run or sl_bt_pop_event. */
uint32_t manekey_mg24_rtos_ble_event(struct manekey_mg24_rtos_ble *binding,
    sl_bt_msg_t *event, size_t available);
/* Bind exactly once before starting the SDK. Neither binding nor owners may be
 * moved or dropped while the event task can execute; no unbind is provided. */
int manekey_mg24_rtos_ble_bind(struct manekey_mg24_rtos_ble *binding);
int manekey_mg24_rtos_ble_is_bound(void);
/* Publish only after sl_bt_rtos_init has installed its BGAPI delegate. */
int manekey_mg24_rtos_ble_sdk_started(struct manekey_mg24_rtos_ble *binding);
void sl_bt_on_event(sl_bt_msg_t *event);
#endif
