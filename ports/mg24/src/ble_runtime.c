#include "ble_runtime.h"
#include "sl_bt_stack_init.h"
#include <limits.h>
/* Pinned sl_bluetooth.c.jinja uses this after init in bare-metal always-on mode. */
extern sl_status_t sli_bt_system_start_bluetooth(void);


static sl_status_t fail(struct manekey_mg24_ble_runtime *r, sl_status_t status) {
    r->phase = MG24_BLE_FAILED;
    r->connection = UINT8_MAX;
    r->error = status;
    return status;
}
static sl_status_t advertise(struct manekey_mg24_ble_runtime *r) {
    /* Legacy non-GATT experiment advertisement. */
    const uint8_t data[] = {2, 1, 6, 8, 9, 'M','G','2','4','L','A','B'};
    sl_status_t status;
    if (!r->has_advertiser) {
        r->last_operation = MG24_OP_AD_CREATE;
        status = sl_bt_advertiser_create_set(&r->advertiser);
        if (status != SL_STATUS_OK) return fail(r, status);
        r->has_advertiser = true;
        if (r->advertising_data != NULL) {
            uint8_t advertisement[31], scan[31];
            size_t advertisement_length = 0, scan_length = 0;
            if (r->register_gatt == NULL) return fail(r, SL_STATUS_INVALID_STATE);
            r->last_operation = MG24_OP_AD_ENCODE;
            status = r->advertising_data(advertisement, &advertisement_length, scan, &scan_length);
            if (status != SL_STATUS_OK) return fail(r, status);
            if (advertisement_length == 0 || advertisement_length > 31 || scan_length == 0 || scan_length > 31)
                return fail(r, SL_STATUS_INVALID_PARAMETER);
            r->last_operation = MG24_OP_AD_DATA;
            status = sl_bt_legacy_advertiser_set_data(r->advertiser, 0, advertisement_length, advertisement);
            if (status != SL_STATUS_OK) return fail(r, status);
            r->last_operation = MG24_OP_SCAN_DATA;
            status = sl_bt_legacy_advertiser_set_data(r->advertiser, 1, scan_length, scan);
            if (status != SL_STATUS_OK) return fail(r, status);
        } else {
            r->last_operation = MG24_OP_AD_DATA;
            status = sl_bt_legacy_advertiser_set_data(r->advertiser, 0, sizeof(data), data);
            if (status != SL_STATUS_OK) return fail(r, status);
        }
        r->last_operation = MG24_OP_AD_TIMING;
        status = sl_bt_advertiser_set_timing(r->advertiser, 160, 160, 0, 0);
        if (status != SL_STATUS_OK) return fail(r, status);
    }
    r->last_operation = MG24_OP_AD_START;
    status = sl_bt_legacy_advertiser_start(r->advertiser, sl_bt_legacy_advertiser_connectable);
    if (status != SL_STATUS_OK) return fail(r, status);
    r->phase = MG24_BLE_ADVERTISING;
    return SL_STATUS_OK;
}
sl_status_t manekey_mg24_ble_start(struct manekey_mg24_ble_runtime *r) {
    if (r == NULL) return SL_STATUS_NULL_POINTER;
    if (r->phase != MG24_BLE_OFF) return SL_STATUS_INVALID_STATE;
    r->connection = UINT8_MAX;
    r->has_advertiser = false;
    r->security_closing = false;
    r->phase = MG24_BLE_STARTING;
    /* Follow the pinned generated bare-metal wrapper, not the public on-demand API. */
    r->last_operation = MG24_OP_STACK_INIT;
    sl_status_t status = sl_bt_stack_init();
    if (status == SL_STATUS_OK) {
        r->last_operation = MG24_OP_STACK_START;
        status = sli_bt_system_start_bluetooth();
    }
    return status == SL_STATUS_OK ? status : fail(r, status);
}
static sl_status_t apply_event(struct manekey_mg24_ble_runtime *r,
                               sl_bt_msg_t *event, bool *available, bool defer_advertising) {
    if (available != NULL) *available = false;
    if (r == NULL || event == NULL || available == NULL) return SL_STATUS_NULL_POINTER;
    if (r->phase == MG24_BLE_FAILED) return r->error;
    if (r->phase == MG24_BLE_OFF) return SL_STATUS_INVALID_STATE;
    sl_status_t status;
    const uint32_t id = SL_BT_MSG_ID(event->header);
    r->last_event = id;
    r->last_operation = MG24_OP_EVENT;
    if (id == sl_bt_evt_system_error_id || id == sl_bt_evt_system_stopped_id)
        return fail(r, SL_STATUS_INVALID_STATE);
    if (id == sl_bt_evt_system_boot_id) {
        if (r->phase != MG24_BLE_STARTING) return fail(r, SL_STATUS_INVALID_STATE);
        if (r->register_gatt != NULL) {
            /* Pairable/Just Works policy for the active PS-key owner.
             * Encryption is observed later, never inferred from these calls. */
            r->last_operation = MG24_OP_SM_CONFIGURE;
            status = sl_bt_sm_configure(0, sl_bt_sm_io_capability_noinputnooutput);
            if (status != SL_STATUS_OK) return fail(r, status);
            r->last_operation = MG24_OP_BONDABLE;
            status = sl_bt_sm_set_bondable_mode(1);
            if (status != SL_STATUS_OK) return fail(r, status);
            r->last_operation = MG24_OP_GATT_REGISTER;
            status = r->register_gatt(&r->gatt);
            if (status != SL_STATUS_OK) return fail(r, status);
        }
        if (defer_advertising) {
            r->phase = MG24_BLE_RESTARTING;
            return SL_STATUS_OK;
        }
        return advertise(r);
    }
    if (id == sl_bt_evt_connection_opened_id) {
        if (r->phase != MG24_BLE_ADVERTISING || r->generation == UINT32_MAX)
            return fail(r, SL_STATUS_INVALID_STATE);
        ++r->generation;
        r->connection = event->data.evt_connection_opened.connection;
        r->phase = MG24_BLE_CONNECTED;
        r->security_closing = false;
        if (r->register_gatt != NULL) {
            r->last_operation = MG24_OP_SECURITY;
            status = sl_bt_sm_increase_security(r->connection);
            if (status != SL_STATUS_OK) return fail(r, status);
        }
    }
    else if (id == sl_bt_evt_connection_closed_id) {
        if (r->phase != MG24_BLE_CONNECTED
            || event->data.evt_connection_closed.connection != r->connection
            || r->generation == UINT32_MAX) return fail(r, SL_STATUS_INVALID_STATE);
        ++r->generation;
        r->connection = UINT8_MAX;
        /* Deliver invalidation before advertising is resumed by next poll. */
        r->phase = MG24_BLE_RESTARTING;
    } else if (id == sl_bt_evt_sm_bonding_failed_id) {
        if (r->phase != MG24_BLE_CONNECTED || r->security_closing
            || event->data.evt_sm_bonding_failed.connection != r->connection) return SL_STATUS_OK;
        r->last_operation = MG24_OP_CLOSE;
        status = sl_bt_connection_close(r->connection);
        if (status != SL_STATUS_OK) return fail(r, status);
        r->security_closing = true;
        /* Forward invalidation now; re-advertise only after actual closed event. */
    } else if (r->phase != MG24_BLE_CONNECTED) {
        return SL_STATUS_OK;
    }
    *available = true;
    return SL_STATUS_OK;
}
static sl_status_t poll(struct manekey_mg24_ble_runtime *r,
                       sl_bt_msg_t *event, bool *available, bool defer_advertising) {
    if (available != NULL) *available = false;
    if (r == NULL || event == NULL || available == NULL) return SL_STATUS_NULL_POINTER;
    if (r->phase == MG24_BLE_FAILED) return r->error;
    if (r->phase == MG24_BLE_OFF) return SL_STATUS_INVALID_STATE;
    r->last_event = 0;
    if (r->phase == MG24_BLE_RESTARTING) return advertise(r);
    r->last_operation = MG24_OP_RUN;
    sl_bt_run();
    r->last_operation = MG24_OP_POP;
    sl_status_t status = sl_bt_pop_event(event);
    if (status == SL_STATUS_NOT_FOUND) return SL_STATUS_OK;
    if (status != SL_STATUS_OK) return fail(r, status);
    return apply_event(r, event, available, defer_advertising);
}

#if defined(MANEKEY_MG24_RTOS_CANDIDATE)
/* The RTOS adaptation owns stack init/run/pop. The caller owns synchronization
 * and must forward closure before calling resume_advertising. */
sl_status_t manekey_mg24_ble_rtos_prepare(struct manekey_mg24_ble_runtime *r) {
    if (r == NULL) return SL_STATUS_NULL_POINTER;
    if (r->phase != MG24_BLE_OFF) return SL_STATUS_INVALID_STATE;
    r->connection = UINT8_MAX;
    r->has_advertiser = false;
    r->security_closing = false;
    r->phase = MG24_BLE_STARTING;
    return SL_STATUS_OK;
}
sl_status_t manekey_mg24_ble_rtos_event(struct manekey_mg24_ble_runtime *r,
    sl_bt_msg_t *event, bool *available) {
    if (available != NULL) *available = false;
    if (r != NULL && r->phase == MG24_BLE_RESTARTING) return SL_STATUS_INVALID_STATE;
    return apply_event(r, event, available, true);
}
sl_status_t manekey_mg24_ble_rtos_resume_advertising(struct manekey_mg24_ble_runtime *r) {
    if (r == NULL) return SL_STATUS_NULL_POINTER;
    if (r->phase != MG24_BLE_RESTARTING) return SL_STATUS_INVALID_STATE;
    return advertise(r);
}
#endif
sl_status_t manekey_mg24_ble_poll(struct manekey_mg24_ble_runtime *r,
                               sl_bt_msg_t *event, bool *available) {
    return poll(r, event, available, false);
}

struct scoped_poll {
    struct manekey_mg24_ble_runtime *runtime;
    sl_bt_msg_t *event;
    bool available;
    unsigned calls;
    sl_status_t status;
};
static unsigned sdk_scope_active;
uint32_t manekey_mg24_ble_scope_outside_sdk(void) { return sdk_scope_active == 0; }
static sl_status_t poll_operation(void *context) {
    struct scoped_poll *call = context;
    if (++call->calls != 1) return SL_STATUS_INVALID_STATE;
    if (sdk_scope_active) return SL_STATUS_INVALID_STATE;
    sdk_scope_active = 1;
    call->status = poll(call->runtime, call->event, &call->available, true);
    sdk_scope_active = 0;
    return call->status;
}
sl_status_t manekey_mg24_ble_poll_scoped(struct manekey_mg24_ble_runtime *r,
    sl_bt_msg_t *event, bool *available, manekey_mg24_scope_executor execute, void *owner) {
    if (available != NULL) *available = false;
    if (r == NULL || event == NULL || available == NULL || execute == NULL || owner == NULL)
        return SL_STATUS_NULL_POINTER;
    if (r->phase == MG24_BLE_FAILED) return r->error;
    if (r->phase == MG24_BLE_OFF) return SL_STATUS_INVALID_STATE;
    if (sdk_scope_active) return fail(r, SL_STATUS_INVALID_STATE);
    if (r->phase == MG24_BLE_RESTARTING) {
        /* Starting a new advertiser while system_halt(1) is in force is not
         * qualified. Issue only the advertisement commands after resume. No
         * storage admission is open here: any persistent callback must deny
         * mutation, never silently bypass its provider's gate. */
        sdk_scope_active = 1;
        sl_status_t status = advertise(r);
        sdk_scope_active = 0;
        return status;
    }
    struct scoped_poll call = {.runtime = r, .event = event, .status = SL_STATUS_INVALID_STATE};
    sl_status_t status = execute(owner, poll_operation, &call);
    /* Never expose an event before the entire scope, including resume, succeeds. */
    if (status != SL_STATUS_OK) return fail(r, status);
    if (call.calls != 1) return fail(r, SL_STATUS_INVALID_STATE);
    if (call.status != SL_STATUS_OK) return fail(r, call.status);
    *available = call.available;
    return SL_STATUS_OK;
}
