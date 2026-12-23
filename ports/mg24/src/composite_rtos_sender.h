#ifndef MANEKEY_MG24_RTOS_SENDER_H
#define MANEKEY_MG24_RTOS_SENDER_H
#include "composite_rtos.h"
#include "composite_rtos_notification.h"
#include "ble_runtime.h"

/* Candidate-only reservation contract: begin returns 0 only after excluding
 * worker Flash operations and competing events, while allowing SDK persistence
 * callbacks to obtain the owner mutex. Return 1 for a known busy reservation;
 * other values indicate a fault. end releases only a successfully acquired
 * reservation. Unknown SDK completion requires retaining this entire object. */
struct manekey_mg24_rtos_sender {
    struct manekey_mg24_rtos_worker *worker;
    void *table;
    void *reservation;
    uint32_t (*begin)(void *);
    uint32_t (*end)(void *);
    struct manekey_mg24_notification_packet packet;
};

/* 0=completed/no output, 1=known backpressure/busy, other=fault. On fault the
 * caller must stop and retain sender, task stacks and any held reservation. */
uint32_t manekey_mg24_rtos_send_turn(struct manekey_mg24_rtos_sender *sender,
    uint8_t connection, uint16_t characteristic);
/* Read the current link under the same reservation used for send. */
uint32_t manekey_mg24_rtos_send_active(struct manekey_mg24_rtos_sender *sender,
    const struct manekey_mg24_ble_runtime *runtime);
#endif
