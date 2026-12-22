/* Offline candidate. The SDK, persistence and radio ownership remain unqualified. */
#ifndef MANEKEY_MG24_RTOS_CANDIDATE
#error "MG24 RTOS BLE binding requires explicit candidate selection"
#endif
#include "composite_rtos_ble.h"
#include "ble_event.h"
#include "ble_vectors.h"

extern uint32_t manekey_mg24_ble_deliver(void *, const void *, const uint8_t *, size_t, const void *);
enum { REJECT = 0x21 };
static _Atomic(struct manekey_mg24_rtos_ble *) bound;

int manekey_mg24_rtos_ble_is_bound(void) {
    return atomic_load_explicit(&bound, memory_order_acquire) != NULL;
}

int manekey_mg24_rtos_ble_sdk_started(struct manekey_mg24_rtos_ble *binding) {
    if (binding == NULL || atomic_load_explicit(&bound, memory_order_acquire) != binding)
        return 0;
    bool expected = false;
    return atomic_compare_exchange_strong_explicit(&binding->sdk_started, &expected, true,
        memory_order_release, memory_order_relaxed);
}

int manekey_mg24_rtos_ble_bind(struct manekey_mg24_rtos_ble *binding) {
    if (binding == NULL || binding->worker == NULL || binding->runtime == NULL
        || binding->table == NULL || binding->runtime->phase != MG24_BLE_STARTING)
        return 0;
    if (!manekey_mg24_rtos_enter(binding->worker)) return 0;
    if (!manekey_mg24_rtos_leave(binding->worker)) return 0;
    struct manekey_mg24_rtos_ble *empty = NULL;
    return atomic_compare_exchange_strong_explicit(&bound, &empty, binding,
        memory_order_release, memory_order_relaxed);
}

/* The generated SDK callback is weak; this strong definition is candidate-only. */
void sl_bt_on_event(sl_bt_msg_t *event) {
    struct manekey_mg24_rtos_ble *binding = atomic_load_explicit(&bound, memory_order_acquire);
    if (binding == NULL) return;
    if (event == NULL || manekey_mg24_rtos_ble_event(binding, event, sizeof(*event)) != 0)
        manekey_mg24_rtos_fault(binding->worker);
}

uint32_t manekey_mg24_rtos_ble_event(struct manekey_mg24_rtos_ble *binding,
    sl_bt_msg_t *event, size_t available) {
    if (binding == NULL || binding->worker == NULL) return REJECT;
    if (binding->runtime == NULL || binding->table == NULL || event == NULL
        || available < sizeof(event->header) || available > sizeof(*event)
        || SL_BT_MSG_LEN(event->header) > available - sizeof(event->header)) {
        manekey_mg24_rtos_fault(binding->worker);
        return REJECT;
    }
    /* The SDK can deliver these directly from its Bluetooth thread after it
     * has stopped servicing BGAPI. Never wait for a gate held by a task that
     * may itself be waiting for that thread. */
    uint32_t id = SL_BT_MSG_ID(event->header);
    if (id == sl_bt_evt_system_error_id || id == sl_bt_evt_system_stopped_id) {
        manekey_mg24_rtos_fault(binding->worker);
        return REJECT;
    }
    /* The SDK can schedule this task before sl_bt_rtos_init installs BGAPI. */
    uint32_t freq = osKernelGetTickFreq();
    if (freq == 0 || freq > UINT32_MAX / 30) {
        manekey_mg24_rtos_fault(binding->worker);
        return REJECT;
    }
    uint32_t start = osKernelGetTickCount();
    while (!atomic_load_explicit(&binding->sdk_started, memory_order_acquire)) {
        if (manekey_mg24_rtos_ready(binding->worker) > 1
            || (uint32_t)(osKernelGetTickCount() - start) >= freq * 30
            || osDelay(1) != osOK) {
            manekey_mg24_rtos_fault(binding->worker);
            return REJECT;
        }
    }
    if (manekey_mg24_rtos_reserve_wait(binding->worker) != 0) return REJECT;
    /* RTOS stack startup is asynchronous; validate only after its boot event. */
    if (SL_BT_MSG_ID(event->header) == sl_bt_evt_system_boot_id
        && !manekey_mg24_ble_priorities_valid()) {
        manekey_mg24_rtos_fault(binding->worker);
        (void)manekey_mg24_rtos_unreserve(binding->worker);
        return REJECT;
    }
    struct manekey_mg24_event decoded;
    uint8_t payload[255];
    int recognized = manekey_mg24_decode_event(event, available, &decoded, payload, sizeof(payload));
    bool forward = false;
    sl_status_t status = recognized < 0 ? SL_STATUS_INVALID_PARAMETER
        : manekey_mg24_ble_rtos_event(binding->runtime, event, &forward);
    uint32_t delivery = 0;
    if (status == SL_STATUS_OK && forward && recognized == 1) {
        if (!manekey_mg24_rtos_enter_reserved(binding->worker)) {
            manekey_mg24_rtos_fault(binding->worker);
            return REJECT;
        }
        delivery = manekey_mg24_ble_deliver(binding->table, &decoded, payload,
            decoded.length, &binding->runtime->gatt);
        if (!manekey_mg24_rtos_leave_reserved(binding->worker)) {
            manekey_mg24_rtos_fault(binding->worker);
            return REJECT;
        }
        if (delivery > 1) status = SL_STATUS_INVALID_STATE;
    }
    if (status == SL_STATUS_OK && SL_BT_MSG_ID(event->header) == sl_bt_evt_gatt_server_user_write_request_id) {
        status = sl_bt_gatt_server_send_user_write_response(
            event->data.evt_gatt_server_user_write_request.connection,
            event->data.evt_gatt_server_user_write_request.characteristic,
            delivery == 1 ? 0 : 0x0e);
    }
    /* Forward the close to Rust before a new link can be advertised. */
    if (status == SL_STATUS_OK && binding->runtime->phase == MG24_BLE_RESTARTING)
        status = manekey_mg24_ble_rtos_resume_advertising(binding->runtime);
    if (status == SL_STATUS_OK && SL_BT_MSG_ID(event->header) == sl_bt_evt_system_boot_id
        && !manekey_mg24_rtos_enable(binding->worker)) status = SL_STATUS_INVALID_STATE;
    if (status != SL_STATUS_OK) {
        manekey_mg24_rtos_fault(binding->worker);
        return REJECT;
    }
    if (manekey_mg24_rtos_unreserve(binding->worker) != 0) {
        manekey_mg24_rtos_fault(binding->worker);
        return REJECT;
    }
    return status == SL_STATUS_OK ? 0 : REJECT;
}
