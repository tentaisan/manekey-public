#ifndef MANEKEY_MG24_PSKEY_BRIDGE_H
#define MANEKEY_MG24_PSKEY_BRIDGE_H
#include <stdint.h>
#include <stddef.h>

enum { MANEKEY_PSKEY_OK = 0, MANEKEY_PSKEY_MISSING = 1,
       MANEKEY_PSKEY_DENIED = 2, MANEKEY_PSKEY_IO = 3, MANEKEY_PSKEY_SIZE = 4 };
typedef struct {
  void *context;
  uint32_t (*ready)(void *context);
  uint32_t (*remove)(void *context, uint32_t key);
  uint32_t (*read)(void *context, uint32_t key, uint8_t *output, size_t size);
  uint32_t (*write)(void *context, uint32_t key, const uint8_t *value, size_t size);
  uint32_t (*enumerate)(void *context, uint32_t min, uint32_t max,
                        uint32_t *keys, size_t capacity, size_t *count);
    uint32_t (*size)(void *context, uint32_t key, size_t *length);
} manekey_pskey_owner;

/* Trusted composition only: serialize all calls and bind/unbind while quiescent.
 * A second owner is refused until explicit unbind, including after an I/O failure.
 * Copies the table, not its context. Context must outlive every call until unbind.
 * This is not an IRQ/core synchronization primitive or a physical NVM3 driver. */
/* Read buffers must be valid, exclusive and disjoint from the binding/context.
 * Read returns OK only for the exact object size. Errors clear caller output. */
/* Write bytes are borrowed only during the call, immutable and disjoint from
 * the owner context. A failed publication closes this binding until unbound. */
int manekey_mg24_pskey_bind(const manekey_pskey_owner *owner);
#endif
