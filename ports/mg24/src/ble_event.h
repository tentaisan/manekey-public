#ifndef MANEKEY_MG24_BLE_EVENT_H
#define MANEKEY_MG24_BLE_EVENT_H
#include <stddef.h>
#include <stdint.h>

/* Normalized values only: never expose packed vendor structs to Rust references. */
/* Open/close connection handles do not establish encryption or authorization. */
/* Per event id: parameters.opcode=raw security_mode; characteristic_status
 * .opcode=status_flags, .offset=client_config_flags, .attribute=characteristic.
 * Unused fields stay zero. Consumers must match the id before reading fields. */
struct manekey_mg24_event {
  uint32_t id;
  uint16_t attribute;
  uint16_t offset;
  uint16_t reason;
  uint16_t length;
  uint8_t connection;
  uint8_t opcode;
  uint8_t reserved[2];
};

/* 1=recognized event, 0=unhandled, -1=invalid input, -2=payload capacity.
 * Metadata is zero on all non-success paths. Payload is written only on success.
 * Caller supplies a live SDK message and its available byte count, excluding any
 * uninitialized capacity. All buffers must be valid and non-overlapping.
 */
int manekey_mg24_decode_event(const void *message, size_t available,
                            struct manekey_mg24_event *out,
                            uint8_t *payload, size_t capacity);
#endif
