/* Offline composition candidate. No NSC gateway is installed by this file. */
#include "tz_pskey_ns_candidate.h"
#include <limits.h>
#include <stdint.h>

_Static_assert(sizeof(manekey_mg24_tz_pskey_call) == 24, "wire ABI");

static int address(const void *pointer, uint32_t *out) {
  uintptr_t n = (uintptr_t)pointer;
  if (n > UINT32_MAX) return 0;
  *out = (uint32_t)n;
  return 1;
}

static uint32_t invoke(manekey_mg24_tz_pskey_ns *c, uint32_t operation,
                       uint32_t key, uint32_t max_key, const void *data,
                       size_t length, uint32_t *value) {
  uint32_t descriptor, payload = 0, result = 0;
  if (value) *value = 0;
  if (!c || !c->gateway || c->active || length > UINT32_MAX ||
      !address(&c->call, &descriptor) ||
      (length && (!data || !address(data, &payload))) ||
      ((operation == 2 || operation == 4) && !address(&c->result, &result)))
    return MANEKEY_PSKEY_DENIED;
  c->active = 1;
  c->result = 0;
  c->call = (manekey_mg24_tz_pskey_call){operation, key, max_key, payload,
                                          (uint32_t)length, result};
  uint32_t status = c->gateway(descriptor);
  if (status > MANEKEY_PSKEY_SIZE) status = MANEKEY_PSKEY_IO;
  if (status == MANEKEY_PSKEY_OK && value) *value = c->result;
  c->call = (manekey_mg24_tz_pskey_call){0};
  c->result = 0;
  c->active = 0;
  return status;
}

static uint32_t ready(void *context) {
  manekey_mg24_tz_pskey_ns *c = context;
  /* The bridge's open operation must not succeed merely because a gateway
   * pointer exists: exercise the Secure owner without mutating its store.
   * The first valid PS-key may be absent; that is still an open owner. */
  uint32_t unused = 0;
  uint32_t status = invoke(c, 2, 0x40000, 0, NULL, 0, &unused);
  return status == MANEKEY_PSKEY_MISSING ? MANEKEY_PSKEY_OK : status;
}
static uint32_t remove_key(void *c, uint32_t key) {
  return invoke(c, 3, key, 0, NULL, 0, NULL);
}
static uint32_t read_key(void *c, uint32_t key, uint8_t *out, size_t len) {
  return invoke(c, 0, key, 0, out, len, NULL);
}
static uint32_t write_key(void *c, uint32_t key, const uint8_t *in, size_t len) {
  return invoke(c, 1, key, 0, in, len, NULL);
}
static uint32_t enumerate(void *c, uint32_t min, uint32_t max, uint32_t *keys,
                          size_t capacity, size_t *count) {
  uint32_t result = 0;
  if (!count) return MANEKEY_PSKEY_DENIED;
  *count = 0;
  uint32_t status = invoke(c, 4, min, max, keys, capacity, &result);
  if (status == MANEKEY_PSKEY_OK && (capacity == 0 || result <= capacity)) *count = result;
  else if (status == MANEKEY_PSKEY_OK) status = MANEKEY_PSKEY_IO;
  return status;
}
static uint32_t size_key(void *c, uint32_t key, size_t *length) {
  uint32_t result = 0;
  if (!length) return MANEKEY_PSKEY_DENIED;
  *length = 0;
  uint32_t status = invoke(c, 2, key, 0, NULL, 0, &result);
  if (status == MANEKEY_PSKEY_OK) *length = result;
  return status;
}
int manekey_mg24_tz_pskey_ns_owner(manekey_mg24_tz_pskey_ns *c,
                                    uint32_t (*gateway)(uint32_t),
                                    manekey_pskey_owner *owner) {
  if (!c || !gateway || !owner) return 0;
  *c = (manekey_mg24_tz_pskey_ns){.gateway = gateway};
  *owner = (manekey_pskey_owner){c, ready, remove_key, read_key, write_key,
                                 enumerate, size_key};
  return 1;
}
