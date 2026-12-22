/* Pinned SDK object ABI; no NVM3 Flash/HAL or implicit media creation. */
#include "pskey_bridge.h"
#include "nvm3_generic.h"
#include <string.h>
#if defined(MANEKEY_MG24_RTOS_CANDIDATE)
#include "composite_rtos.h"
#define nvm3_getObjectInfo manekey_mg24_unlocked_getObjectInfo
#define nvm3_open manekey_mg24_unlocked_open
#define nvm3_deleteObject manekey_mg24_unlocked_deleteObject
#define nvm3_readData manekey_mg24_unlocked_readData
#define nvm3_writeData manekey_mg24_unlocked_writeData
#define nvm3_enumObjects manekey_mg24_unlocked_enumObjects
#define MANEKEY_NVM_INTERNAL static
#else
#define MANEKEY_NVM_INTERNAL
#endif

static nvm3_Handle_t handle;
static nvm3_Init_t initialization;
nvm3_Handle_t *nvm3_defaultHandle = &handle;
nvm3_Init_t *nvm3_defaultInit = &initialization;
static manekey_pskey_owner bound;
static int busy, failed;
#if defined(MANEKEY_MG24_RTOS_CANDIDATE)
static int enumeration_failed;
#define ENUM_FAILURE() (enumeration_failed = 1)
#define READ_DIAG(index) ((void)0)
#else
#define ENUM_FAILURE() ((void)0)
#endif
#define PROBE_CALL(kind) ((void)0)
#if defined(__arm__)
_Static_assert(sizeof(manekey_pskey_owner) == 28, "M33 callback table ABI");
#endif

static int thread_context(void) {
#if defined(__arm__)
  uint32_t exception;
  __asm volatile("mrs %0, IPSR" : "=r"(exception));
  return exception == 0;
#else
  return 1;
#endif
}

int manekey_mg24_pskey_bind(const manekey_pskey_owner *owner) {
  if (!thread_context()) return 0;
  if (busy || (owner != NULL && (bound.ready != NULL || owner->context == NULL || owner->ready == NULL || owner->remove == NULL || owner->read == NULL || owner->write == NULL || owner->enumerate == NULL))) return 0;
  handle.hasBeenOpened = false;
  failed = 0;
  bound = owner == NULL ? (manekey_pskey_owner){0} : *owner;
  return 1;
}
static int settings_unchanged(void) {
  return initialization.nvmAdr == NULL && initialization.nvmSize == 0
    && initialization.cachePtr == NULL && initialization.cacheEntryCount == 0
    && initialization.maxObjectSize == 0 && initialization.repackHeadroom == 0
    && initialization.halHandle == NULL;
}
static Ecode_t finish(uint32_t result) {
  busy = 0;
  if (result == MANEKEY_PSKEY_OK) return ECODE_NVM3_OK;
  if (result == MANEKEY_PSKEY_MISSING) return ECODE_NVM3_ERR_KEY_NOT_FOUND;
  if (result == MANEKEY_PSKEY_SIZE) return ECODE_NVM3_ERR_READ_DATA_SIZE;
  failed = 1;
  handle.hasBeenOpened = false;
  return ECODE_NVM3_ERR_NVM_ACCESS;
}
MANEKEY_NVM_INTERNAL Ecode_t nvm3_getObjectInfo(nvm3_Handle_t *h, nvm3_ObjectKey_t key, uint32_t *type, size_t *length) {
  if (type == NULL || length == NULL) return ECODE_NVM3_ERR_PARAMETER;
  *type = 0; *length = 0;
  if (!thread_context() || busy || failed || !handle.hasBeenOpened || bound.size == NULL)
    return ECODE_NVM3_ERR_NOT_OPENED;
  if (h != &handle || !settings_unchanged()) return ECODE_NVM3_ERR_PARAMETER;
  if ((key & 0xffff0000u) != 0x00040000u) return ECODE_NVM3_ERR_KEY_INVALID;
  busy = 1;
  size_t actual = 0;
  Ecode_t result = finish(bound.size(bound.context, key, &actual));
  if (result == ECODE_NVM3_OK) { *type = NVM3_OBJECTTYPE_DATA; *length = actual; }
  return result;
}
MANEKEY_NVM_INTERNAL Ecode_t nvm3_open(nvm3_Handle_t *h, const nvm3_Init_t *i) {
  if (!thread_context()) return ECODE_NVM3_ERR_NOT_OPENED;
  if (h != &handle || i != &initialization || !settings_unchanged()) return ECODE_NVM3_ERR_PARAMETER;
  if (busy || failed || bound.ready == NULL) return ECODE_NVM3_ERR_NOT_OPENED;
  busy = 1;
  uint32_t result = bound.ready(bound.context);
  /* An absent owner is not an empty, successfully opened medium. */
  if (result == MANEKEY_PSKEY_MISSING) result = MANEKEY_PSKEY_IO;
  Ecode_t status = finish(result);
  handle.hasBeenOpened = status == ECODE_NVM3_OK;
  return status;
}
MANEKEY_NVM_INTERNAL Ecode_t nvm3_deleteObject(nvm3_Handle_t *h, nvm3_ObjectKey_t key) {
  if (!thread_context()) return ECODE_NVM3_ERR_NOT_OPENED;
  if (h != &handle || !settings_unchanged()) return ECODE_NVM3_ERR_PARAMETER;
  if (busy || failed || !handle.hasBeenOpened || bound.remove == NULL) return ECODE_NVM3_ERR_NOT_OPENED;
  if ((key & 0xffff0000u) != 0x00040000u) return ECODE_NVM3_ERR_KEY_INVALID;
  busy = 1;
  PROBE_CALL(2);
  return finish(bound.remove(bound.context, key));
}
MANEKEY_NVM_INTERNAL Ecode_t nvm3_readData(nvm3_Handle_t *h, nvm3_ObjectKey_t key, void *value, size_t len) {
  if (value == NULL && len != 0) return ECODE_NVM3_ERR_PARAMETER;
  /* Output is caller-owned and cannot alias the binding or private context. */
  volatile uint8_t *out = value;
  for (size_t i = 0; i < len; ++i) out[i] = 0;
  if (!thread_context()) return ECODE_NVM3_ERR_NOT_OPENED;
  if (h != &handle || !settings_unchanged()) return ECODE_NVM3_ERR_PARAMETER;
  if (busy || failed || !handle.hasBeenOpened || bound.read == NULL) return ECODE_NVM3_ERR_NOT_OPENED;
  if ((key & 0xffff0000u) != 0x00040000u) return ECODE_NVM3_ERR_KEY_INVALID;
  busy = 1;
  PROBE_CALL(0);
  Ecode_t result = finish(bound.read(bound.context, key, value, len));
  if (result != ECODE_NVM3_OK) {
    for (size_t i = 0; i < len; ++i) out[i] = 0;
  }
  return result;
}

MANEKEY_NVM_INTERNAL Ecode_t nvm3_writeData(nvm3_Handle_t *h, nvm3_ObjectKey_t key, const void *value, size_t len) {
  if (value == NULL && len != 0) return ECODE_NVM3_ERR_PARAMETER;
  if (!thread_context()) return ECODE_NVM3_ERR_NOT_OPENED;
  if (h != &handle || !settings_unchanged()) return ECODE_NVM3_ERR_PARAMETER;
  if (busy || failed || !handle.hasBeenOpened || bound.write == NULL) return ECODE_NVM3_ERR_NOT_OPENED;
  if ((key & 0xffff0000u) != 0x00040000u) return ECODE_NVM3_ERR_KEY_INVALID;
  busy = 1;
  PROBE_CALL(1);
  return finish(bound.write(bound.context, key, value, len));
}

MANEKEY_NVM_INTERNAL size_t nvm3_enumObjects(nvm3_Handle_t *h, nvm3_ObjectKey_t *keys, size_t capacity,
                        nvm3_ObjectKey_t min, nvm3_ObjectKey_t max) {
#if defined(MANEKEY_MG24_RTOS_CANDIDATE)
  enumeration_failed = 0;
#endif
  if (keys == NULL && capacity != 0) { ENUM_FAILURE(); return 0; }
  for (size_t i = 0; i < capacity; ++i) keys[i] = 0;
  if (!thread_context() || h != &handle || !settings_unchanged()
      || busy || failed || !handle.hasBeenOpened || bound.enumerate == NULL) { ENUM_FAILURE(); return 0; }
  if (min < 0x40000u) min = 0x40000u;
  if (max > 0x4ffffu) max = 0x4ffffu;
  if (min > max) return 0;
  busy = 1;
  size_t count = 0;
  uint32_t result = bound.enumerate(bound.context, min, max, keys, capacity, &count);
  if (capacity != 0 && count > capacity) result = MANEKEY_PSKEY_IO;
  if (finish(result) == ECODE_NVM3_OK) return count;
  ENUM_FAILURE();
  for (size_t i = 0; i < capacity; ++i) keys[i] = 0;
  return 0;
}

#if defined(MANEKEY_MG24_RTOS_CANDIDATE)
#undef nvm3_getObjectInfo
#undef nvm3_open
#undef nvm3_deleteObject
#undef nvm3_readData
#undef nvm3_writeData
#undef nvm3_enumObjects

static Ecode_t scoped_getObjectInfo(nvm3_Handle_t *h, nvm3_ObjectKey_t key, uint32_t *type, size_t *length) {
  if (type != NULL) *type = 0;
  if (length != NULL) *length = 0;
  int acquired;
  if (!manekey_mg24_rtos_storage_scope_enter(&acquired)) return ECODE_NVM3_ERR_NVM_ACCESS;
  Ecode_t result = manekey_mg24_unlocked_getObjectInfo(h, key, type, length);
  if (manekey_mg24_rtos_storage_scope_leave(acquired)) return result;
  if (type != NULL) *type = 0;
  if (length != NULL) *length = 0;
  return ECODE_NVM3_ERR_NVM_ACCESS;
}
static Ecode_t scoped_open(nvm3_Handle_t *h, const nvm3_Init_t *init) {
  int acquired;
  if (!manekey_mg24_rtos_storage_scope_enter(&acquired)) return ECODE_NVM3_ERR_NVM_ACCESS;
  Ecode_t result = manekey_mg24_unlocked_open(h, init);
  return manekey_mg24_rtos_storage_scope_leave(acquired) ? result : ECODE_NVM3_ERR_NVM_ACCESS;
}
static Ecode_t scoped_deleteObject(nvm3_Handle_t *h, nvm3_ObjectKey_t key) {
  int acquired;
  if (!manekey_mg24_rtos_storage_scope_enter(&acquired)) return ECODE_NVM3_ERR_NVM_ACCESS;
  Ecode_t result = manekey_mg24_unlocked_deleteObject(h, key);
  return manekey_mg24_rtos_storage_scope_leave(acquired) ? result : ECODE_NVM3_ERR_NVM_ACCESS;
}
static Ecode_t scoped_readData(nvm3_Handle_t *h, nvm3_ObjectKey_t key, void *value, size_t len) {
  int acquired;
  if (manekey_mg24_rtos_storage_scope_enter(&acquired)) {
    Ecode_t result = manekey_mg24_unlocked_readData(h, key, value, len);
    if (manekey_mg24_rtos_storage_scope_leave(acquired)) {
      READ_DIAG(result == ECODE_NVM3_OK ? 0 : result == ECODE_NVM3_ERR_NVM_ACCESS ? 1 : 4);
      return result;
    }
    READ_DIAG(2);
  } else {
    READ_DIAG(3);
  }
  if (value != NULL) { volatile uint8_t *out = value; for (size_t i = 0; i < len; ++i) out[i] = 0; }
  return ECODE_NVM3_ERR_NVM_ACCESS;
}
static Ecode_t scoped_writeData(nvm3_Handle_t *h, nvm3_ObjectKey_t key, const void *value, size_t len) {
  int acquired;
  if (!manekey_mg24_rtos_storage_scope_enter(&acquired)) return ECODE_NVM3_ERR_NVM_ACCESS;
  Ecode_t result = manekey_mg24_unlocked_writeData(h, key, value, len);
  return manekey_mg24_rtos_storage_scope_leave(acquired) ? result : ECODE_NVM3_ERR_NVM_ACCESS;
}
static size_t scoped_enumObjects(nvm3_Handle_t *h, nvm3_ObjectKey_t *keys, size_t capacity,
                        nvm3_ObjectKey_t min, nvm3_ObjectKey_t max) {
  int acquired;
  if (manekey_mg24_rtos_storage_scope_enter(&acquired)) {
    size_t count = manekey_mg24_unlocked_enumObjects(h, keys, capacity, min, max);
    int enum_error = enumeration_failed;
    if (manekey_mg24_rtos_storage_scope_leave(acquired) && !enum_error) return count;
  }
  /* This API cannot represent failure. Returning zero would let the SDK
   * interpret an unavailable store as an empty bond database. */
  if (keys != NULL) for (size_t i = 0; i < capacity; ++i) keys[i] = 0;
  manekey_mg24_rtos_storage_scope_fail_stop();
}

enum ps_operation { PS_OPEN, PS_INFO, PS_DELETE, PS_READ, PS_WRITE, PS_ENUM };
struct ps_request {
  enum ps_operation operation;
  nvm3_Handle_t *handle;
  nvm3_ObjectKey_t key, min, max;
  const nvm3_Init_t *init;
  void *output;
  const void *input;
  size_t length, *actual;
  uint32_t *type;
  Ecode_t status;
  size_t count;
};
enum { PS_TRANSFER_BYTES = 4096 };
static atomic_bool ps_slot_claimed;
static struct ps_request ps_slot;
static size_t ps_actual;
static uint32_t ps_type;
static uint32_t ps_buffer[PS_TRANSFER_BYTES / sizeof(uint32_t)]
    __attribute__((section(".ble_context"), aligned(8)));
static struct ps_request *ps_claim(enum ps_operation operation) {
  bool expected = false;
  if (!atomic_compare_exchange_strong_explicit(&ps_slot_claimed, &expected, true,
      memory_order_acq_rel, memory_order_acquire)) return NULL;
  ps_slot = (struct ps_request){.operation = operation, .status = ECODE_NVM3_ERR_NVM_ACCESS};
  ps_actual = 0; ps_type = 0;
  return &ps_slot;
}
static void ps_release(void) {
  volatile uint8_t *bytes = (volatile uint8_t *)ps_buffer;
  for (size_t i = 0; i < sizeof(ps_buffer); ++i) bytes[i] = 0;
  ps_slot = (struct ps_request){0};
  ps_actual = 0; ps_type = 0;
  atomic_store_explicit(&ps_slot_claimed, false, memory_order_release);
}
static void ps_execute(void *context) {
  struct ps_request *r = context;
  switch (r->operation) {
    case PS_OPEN: r->status = scoped_open(r->handle, r->init); break;
    case PS_INFO: r->status = scoped_getObjectInfo(r->handle, r->key, r->type, r->actual); break;
    case PS_DELETE: r->status = scoped_deleteObject(r->handle, r->key); break;
    case PS_READ: r->status = scoped_readData(r->handle, r->key, r->output, r->length); break;
    case PS_WRITE: r->status = scoped_writeData(r->handle, r->key, r->input, r->length); break;
    case PS_ENUM: r->count = scoped_enumObjects(r->handle, r->output, r->length, r->min, r->max); break;
  }
}
Ecode_t nvm3_open(nvm3_Handle_t *h, const nvm3_Init_t *init) {
  struct ps_request *r = ps_claim(PS_OPEN);
  if (r == NULL) return ECODE_NVM3_ERR_NVM_ACCESS;
  r->handle = h; r->init = init;
  Ecode_t status = manekey_mg24_rtos_storage_call(ps_execute, r) ? r->status : ECODE_NVM3_ERR_NVM_ACCESS;
  ps_release(); return status;
}
Ecode_t nvm3_getObjectInfo(nvm3_Handle_t *h, nvm3_ObjectKey_t key, uint32_t *type, size_t *length) {
  if (type != NULL) *type = 0;
  if (length != NULL) *length = 0;
  if (type == NULL || length == NULL) return ECODE_NVM3_ERR_PARAMETER;
  struct ps_request *r = ps_claim(PS_INFO);
  if (r == NULL) return ECODE_NVM3_ERR_NVM_ACCESS;
  r->handle = h; r->key = key; r->type = &ps_type; r->actual = &ps_actual;
  Ecode_t status = manekey_mg24_rtos_storage_call(ps_execute, r) ? r->status : ECODE_NVM3_ERR_NVM_ACCESS;
  if (status == ECODE_NVM3_OK) { *type = ps_type; *length = ps_actual; }
  ps_release(); return status;
}
Ecode_t nvm3_deleteObject(nvm3_Handle_t *h, nvm3_ObjectKey_t key) {
  struct ps_request *r = ps_claim(PS_DELETE);
  if (r == NULL) return ECODE_NVM3_ERR_NVM_ACCESS;
  r->handle = h; r->key = key;
  Ecode_t status = manekey_mg24_rtos_storage_call(ps_execute, r) ? r->status : ECODE_NVM3_ERR_NVM_ACCESS;
  ps_release(); return status;
}
Ecode_t nvm3_readData(nvm3_Handle_t *h, nvm3_ObjectKey_t key, void *value, size_t len) {
  if (value == NULL && len != 0) return ECODE_NVM3_ERR_PARAMETER;
  if (value != NULL) { volatile uint8_t *out = value; for (size_t i = 0; i < len; ++i) out[i] = 0; }
  if (len > sizeof(ps_buffer)) return ECODE_NVM3_ERR_READ_DATA_SIZE;
  struct ps_request *r = ps_claim(PS_READ);
  if (r == NULL) return ECODE_NVM3_ERR_NVM_ACCESS;
  r->handle = h; r->key = key; r->output = ps_buffer; r->length = len;
  Ecode_t status = manekey_mg24_rtos_storage_call(ps_execute, r) ? r->status : ECODE_NVM3_ERR_NVM_ACCESS;
  if (status == ECODE_NVM3_OK && len != 0) memcpy(value, ps_buffer, len);
  ps_release(); return status;
}
Ecode_t nvm3_writeData(nvm3_Handle_t *h, nvm3_ObjectKey_t key, const void *value, size_t len) {
  if ((value == NULL && len != 0) || len > sizeof(ps_buffer)) return ECODE_NVM3_ERR_PARAMETER;
  struct ps_request *r = ps_claim(PS_WRITE);
  if (r == NULL) return ECODE_NVM3_ERR_NVM_ACCESS;
  if (len != 0) memcpy(ps_buffer, value, len);
  r->handle = h; r->key = key; r->input = ps_buffer; r->length = len;
  Ecode_t status = manekey_mg24_rtos_storage_call(ps_execute, r) ? r->status : ECODE_NVM3_ERR_NVM_ACCESS;
  ps_release(); return status;
}
size_t nvm3_enumObjects(nvm3_Handle_t *h, nvm3_ObjectKey_t *keys, size_t capacity,
                        nvm3_ObjectKey_t min, nvm3_ObjectKey_t max) {
  if ((keys == NULL && capacity != 0) || capacity > sizeof(ps_buffer) / sizeof(*keys))
    manekey_mg24_rtos_storage_scope_fail_stop();
  if (keys != NULL) for (size_t i = 0; i < capacity; ++i) keys[i] = 0;
  struct ps_request *r = ps_claim(PS_ENUM);
  if (r == NULL) manekey_mg24_rtos_storage_scope_fail_stop();
  r->handle = h; r->output = keys == NULL ? NULL : ps_buffer; r->length = capacity; r->min = min; r->max = max;
  if (!manekey_mg24_rtos_storage_call(ps_execute, r)) manekey_mg24_rtos_storage_scope_fail_stop();
  size_t count = r->count;
  if (keys != NULL && capacity != 0 && count != 0) memcpy(keys, ps_buffer, count * sizeof(*keys));
  ps_release(); return count;
}
#endif

uint32_t manekey_mg24_pskey_open_default(void) {
  return nvm3_open(nvm3_defaultHandle, nvm3_defaultInit) == ECODE_NVM3_OK ? 0u : 1u;
}
