#ifndef MANEKEY_MG24_TZ_OFFLINE_CANDIDATE
#error "MG24 TrustZone BLE adapter is an unqualified offline candidate"
#endif
#include "composite_tz_ble.h"
#include <string.h>



enum { EMPTY = 0, HANDLED = 1, FORWARDED = 2, RECEIPT_HANDLED = 2, REJECT = 0x21 };
_Static_assert(SL_STATUS_NO_MORE_RESOURCE == 0x1a, "SDK backpressure status changed");
static uint32_t fault(struct manekey_mg24_tz_ble *owner) {
    if (owner != NULL) owner->fault = 1;
    return REJECT;
}

uint32_t manekey_mg24_tz_ble_init(struct manekey_mg24_tz_ble *owner,
    struct manekey_mg24_ble_runtime *runtime, manekey_mg24_scope_executor execute,
    void *scope_owner) {
    if (owner == NULL || runtime == NULL || execute == NULL || scope_owner == NULL
        || owner->runtime != NULL || owner->execute != NULL || owner->scope_owner != NULL
        || owner->pending || owner->fault) return REJECT;
    uint64_t ticks;
    uint32_t cycles, frequency;
    if (!manekey_mg24_tz_ble_clock_sample(&ticks, &cycles, &frequency)
        || !manekey_mg24_ble_deadline_start_unbounded(&owner->deadline, ticks, cycles, frequency))
        return fault(owner);
    owner->turn = (struct manekey_mg24_ble_turn){ticks, frequency};
    owner->runtime = runtime;
    owner->execute = execute;
    owner->scope_owner = scope_owner;
    return 0;
}

uint32_t manekey_mg24_tz_ble_source(void *context, struct manekey_mg24_event *out,
    uint8_t *payload, size_t capacity, struct manekey_mg24_gatt_handles *handles) {
    struct manekey_mg24_tz_ble *owner = context;
    if (owner == NULL || owner->runtime == NULL || owner->execute == NULL
        || owner->scope_owner == NULL || out == NULL || payload == NULL
        || capacity < 255 || handles == NULL || owner->pending || owner->fault)
        return fault(owner);
    uint64_t ticks;
    uint32_t cycles, frequency;
    if (!manekey_mg24_tz_ble_clock_sample(&ticks, &cycles, &frequency)
        || frequency != owner->turn.frequency
        || manekey_mg24_ble_deadline_poll(&owner->deadline, ticks, cycles) != 0)
        return fault(owner);
    int connected = owner->runtime->phase == MG24_BLE_CONNECTED;
    int ready = manekey_mg24_ble_turn_ready(&owner->turn, ticks, connected);
    if (!ready)
        return EMPTY;
    sl_bt_msg_t message = {0};
    bool available = false;
    memset(out, 0, sizeof(*out));
    memset(handles, 0, sizeof(*handles));
    sl_status_t poll_status = manekey_mg24_ble_poll_scoped(owner->runtime, &message, &available,
                                                           owner->execute, owner->scope_owner);
    if (poll_status != SL_STATUS_OK)
        return fault(owner);
    if (!manekey_mg24_tz_ble_clock_sample(&ticks, &cycles, &frequency)
        || frequency != owner->turn.frequency
        || manekey_mg24_ble_deadline_poll(&owner->deadline, ticks, cycles) != 0)
        return fault(owner);
    owner->turn.completed = ticks;
    if (!available) return owner->runtime->last_event == 0 ? EMPTY : HANDLED;
    int decoded = manekey_mg24_decode_event(&message, 4 + SL_BT_MSG_LEN(message.header),
                                              out, payload, capacity);
    if (decoded < 0) return fault(owner);
    if (decoded == 0) {
        if (SL_BT_MSG_ID(message.header) == sl_bt_evt_gatt_server_user_write_request_id
            || owner->runtime->phase == MG24_BLE_RESTARTING) return fault(owner);
        return HANDLED;
    }
    *handles = owner->runtime->gatt;
    owner->pending_event = *out;
    owner->pending = 1;
    return FORWARDED;
}

uint32_t manekey_mg24_tz_ble_finish(void *context, const struct manekey_mg24_event *event,
    uint32_t result) {
    struct manekey_mg24_tz_ble *owner = context;
    if (owner == NULL || owner->runtime == NULL || owner->fault || !owner->pending
        || event == NULL || memcmp(event, &owner->pending_event, sizeof(*event)) != 0)
        return fault(owner);
    if (event->id == sl_bt_evt_gatt_server_user_write_request_id) {
        if (result > 1 || sl_bt_gatt_server_send_user_write_response(event->connection,
            event->attribute, result == 0 ? 0 : 0x0e) != SL_STATUS_OK) return fault(owner);
    } else if (result != RECEIPT_HANDLED) {
        return fault(owner);
    }
    if (owner->runtime->phase == MG24_BLE_RESTARTING) {
        sl_bt_msg_t ignored = {0};
        bool available = false;
        if (event->id != sl_bt_evt_connection_closed_id
            || manekey_mg24_ble_poll_scoped(owner->runtime, &ignored, &available,
                                             owner->execute, owner->scope_owner) != SL_STATUS_OK
            || available || owner->runtime->phase != MG24_BLE_ADVERTISING) return fault(owner);
        uint64_t ticks;
        uint32_t cycles, frequency;
        if (!manekey_mg24_tz_ble_clock_sample(&ticks, &cycles, &frequency)
            || frequency != owner->turn.frequency
            || manekey_mg24_ble_deadline_poll(&owner->deadline, ticks, cycles) != 0)
            return fault(owner);
        owner->turn.completed = ticks;
    }
    memset(&owner->pending_event, 0, sizeof(owner->pending_event));
    owner->pending = 0;
    return 0;
}

uint32_t manekey_mg24_tz_ble_send(void *context, const uint8_t *bytes, size_t length) {
    struct manekey_mg24_tz_ble *owner = context;
    if (owner == NULL || owner->runtime == NULL || owner->fault || owner->pending
        || owner->runtime->phase != MG24_BLE_CONNECTED || owner->runtime->connection == UINT8_MAX
        || owner->runtime->gatt.attributes[1] == 0 || bytes == NULL || length == 0 || length > 64)
        return fault(owner);
    sl_status_t status = sl_bt_gatt_server_send_notification(owner->runtime->connection,
        owner->runtime->gatt.attributes[1], length, bytes);
    if (status == SL_STATUS_OK) return 0;
    if (status == SL_STATUS_NO_MORE_RESOURCE) return 1;
    return fault(owner);
}
