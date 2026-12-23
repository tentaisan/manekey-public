#ifndef MANEKEY_MG24_ITS_BRIDGE_H
#define MANEKEY_MG24_ITS_BRIDGE_H
#include <stddef.h>
#include <stdint.h>
#include "psa_crypto_its.h"

typedef struct {
  void *context;
  psa_status_t (*set)(void *, uint64_t, const uint8_t *, size_t, uint32_t);
  psa_status_t (*get)(void *, uint64_t, size_t, uint8_t *, size_t);
  psa_status_t (*size)(void *, uint64_t, size_t *);
  psa_status_t (*remove)(void *, uint64_t);
} manekey_its_owner;

/* Trusted serialized Thread context only; no in-flight callback at unbind.
 * Table is copied; context must remain pinned/live until successful unbind.
 * Buffers are borrowed only for each call, disjoint from the owner and table.
 * This bridge supplies no persistence, wrapping, or location-policy fallback. */
int manekey_mg24_its_bind(const manekey_its_owner *owner);
#endif
