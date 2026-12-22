/* Offline NS ITS composition; no gateway is published by this file. */
#include "tz_its_ns_candidate.h"
#include <limits.h>
#include <stdint.h>
_Static_assert(sizeof(manekey_mg24_tz_its_call) == 32, "ITS wire ABI");
static int address(const void *p, uint32_t *out) {
  uintptr_t n = (uintptr_t)p;
  if (n > UINT32_MAX) return 0;
  *out = (uint32_t)n; return 1;
}
static psa_status_t invoke(manekey_mg24_tz_its_ns *c, uint32_t op, uint64_t uid,
                           size_t offset, const void *data, size_t length,
                           uint32_t flags, uint32_t *value) {
  uint32_t descriptor, payload = 0, result = 0;
  if (value) *value = 0;
  if (!c || !c->gateway || c->active || offset > UINT32_MAX || length > 256 ||
      !address(&c->call, &descriptor) ||
      (length && (!data || !address(data, &payload))) ||
      (op == 2 && !address(&c->result, &result))) return PSA_ERROR_STORAGE_FAILURE;
  c->active = 1; c->result = 0;
  c->call = (manekey_mg24_tz_its_call){op, (uint32_t)uid, (uint32_t)(uid >> 32),
      (uint32_t)offset, payload, (uint32_t)length, result, flags};
  int32_t status = c->gateway(descriptor);
  if (status == PSA_SUCCESS && value) *value = c->result;
  c->call = (manekey_mg24_tz_its_call){0}; c->result = 0; c->active = 0;
  return status;
}
static psa_status_t set(void *c, uint64_t uid, const uint8_t *v, size_t n, uint32_t flags) {
  return invoke(c, 0, uid, 0, v, n, flags, NULL);
}
static psa_status_t get(void *c, uint64_t uid, size_t offset, uint8_t *v, size_t n) {
  return invoke(c, 1, uid, offset, v, n, 0, NULL);
}
static psa_status_t size(void *c, uint64_t uid, size_t *out) {
  if (!out) return PSA_ERROR_INVALID_ARGUMENT;
  uint32_t result = 0; *out = 0;
  psa_status_t status = invoke(c, 2, uid, 0, NULL, 0, 0, &result);
  if (status == PSA_SUCCESS) *out = result;
  return status;
}
static psa_status_t remove_uid(void *c, uint64_t uid) {
  return invoke(c, 3, uid, 0, NULL, 0, 0, NULL);
}
int manekey_mg24_tz_its_ns_owner(manekey_mg24_tz_its_ns *c,
                                 int32_t (*gateway)(uint32_t), manekey_its_owner *owner) {
  if (!c || !gateway || !owner) return 0;
  *c = (manekey_mg24_tz_its_ns){.gateway = gateway};
  *owner = (manekey_its_owner){c, set, get, size, remove_uid};
  return 1;
}
