#ifndef MANEKEY_MG24_RTOS_NOTIFICATION_H
#define MANEKEY_MG24_RTOS_NOTIFICATION_H
#include <stddef.h>
#include <stdint.h>

/* Claim output is valid only on return 1. The caller must retain it until the
 * SDK no longer references its bytes; status 2 means unknown completion. */
struct manekey_mg24_notification_ticket {
    uint32_t generation;
    uint64_t sequence;
};
struct manekey_mg24_notification_packet {
    uint8_t connection;
    uint16_t characteristic;
    uint8_t len;
    uint8_t bytes[64];
    struct manekey_mg24_notification_ticket ticket;
};
_Static_assert(offsetof(struct manekey_mg24_notification_packet, ticket) == 72,
               "notification ticket ABI changed");
_Static_assert(sizeof(struct manekey_mg24_notification_packet) == 88,
               "notification packet ABI changed");
uint32_t manekey_mg24_rtos_notification_claim(void *table,
    struct manekey_mg24_notification_packet *output);
uint32_t manekey_mg24_rtos_notification_complete(void *table,
    const struct manekey_mg24_notification_ticket *ticket, uint32_t result);
#endif
