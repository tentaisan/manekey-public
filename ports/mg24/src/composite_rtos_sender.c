#ifndef MANEKEY_MG24_RTOS_CANDIDATE
#error "MG24 RTOS sender is an unqualified candidate"
#endif
#include "composite_rtos_sender.h"
#include "sl_bt_api.h"

enum { RETRY = 1, REJECT = 0x21, NO_RESOURCES = 0x1a };
_Static_assert(SL_STATUS_NO_MORE_RESOURCE == NO_RESOURCES, "SDK backpressure status changed");
extern uint32_t manekey_mg24_ble_tick(void *, uint8_t, uint16_t);

static uint32_t fault(struct manekey_mg24_rtos_sender *sender) {
    if (sender != NULL) manekey_mg24_rtos_fault(sender->worker);
    return REJECT;
}

static uint32_t send_turn(struct manekey_mg24_rtos_sender *sender,
    const struct manekey_mg24_ble_runtime *runtime, uint8_t connection, uint16_t characteristic) {
    if (sender == NULL || sender->worker == NULL || sender->table == NULL
        || sender->reservation == NULL || sender->begin == NULL || sender->end == NULL)
        return fault(sender);
    uint32_t reserve = sender->begin(sender->reservation);
    if (reserve == RETRY) return RETRY;
    if (reserve != 0) return fault(sender);
    if (runtime != NULL) {
        if (runtime->phase == MG24_BLE_FAILED) return fault(sender);
        connection = runtime->phase == MG24_BLE_CONNECTED ? runtime->connection : UINT8_MAX;
        characteristic = runtime->phase == MG24_BLE_CONNECTED ? runtime->gatt.attributes[1] : 0;
    }
    if (!manekey_mg24_rtos_enter_reserved(sender->worker)) return fault(sender);
    uint32_t status = manekey_mg24_ble_tick(sender->table, connection, characteristic);
    uint32_t claim = status == 0
        ? manekey_mg24_rtos_notification_claim(sender->table, &sender->packet) : REJECT;
    if (!manekey_mg24_rtos_leave_reserved(sender->worker) || status != 0 || claim > 1)
        return fault(sender);
    if (claim == 1) {
        if (sender->packet.len == 0 || sender->packet.len > sizeof(sender->packet.bytes)
            || sender->packet.connection != connection || sender->packet.characteristic != characteristic)
            return fault(sender);
        status = sl_bt_gatt_server_send_notification(sender->packet.connection,
            sender->packet.characteristic, sender->packet.len, sender->packet.bytes);
        /* The pinned SDK uses NO_RESOURCES for a known unqueued notification.
         * Other errors retain the packet and reservation as unknown. */
        uint32_t completion = status == SL_STATUS_OK ? 0 : status == NO_RESOURCES ? 1 : 2;
        if (!manekey_mg24_rtos_enter_reserved(sender->worker)) return fault(sender);
        uint32_t completed = manekey_mg24_rtos_notification_complete(sender->table,
            &sender->packet.ticket, completion);
        if (!manekey_mg24_rtos_leave_reserved(sender->worker) || completed != 0)
            return fault(sender);
        if (completion == 2) return fault(sender);
    }
    if (sender->end(sender->reservation) != 0) return fault(sender);
    return claim == 1 && status == NO_RESOURCES ? RETRY : 0;
}

uint32_t manekey_mg24_rtos_send_turn(struct manekey_mg24_rtos_sender *sender,
    uint8_t connection, uint16_t characteristic) {
    return send_turn(sender, NULL, connection, characteristic);
}

uint32_t manekey_mg24_rtos_send_active(struct manekey_mg24_rtos_sender *sender,
    const struct manekey_mg24_ble_runtime *runtime) {
    if (runtime == NULL) return fault(sender);
    return send_turn(sender, runtime, 0, 0);
}
