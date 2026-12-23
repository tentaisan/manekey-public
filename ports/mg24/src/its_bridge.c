#include "its_bridge.h"
#include <limits.h>
#include <string.h>
#if defined(MANEKEY_MG24_RTOS_CANDIDATE)
#include "composite_rtos.h"
static int rtos_acquired;
#define psa_its_set scoped_its_set
#define psa_its_get scoped_its_get
#define psa_its_get_info scoped_its_get_info
#define psa_its_remove scoped_its_remove
#define ITS_INTERNAL static
#else
#define ITS_INTERNAL
#endif

static manekey_its_owner bound;
static int busy;
#if defined(__arm__)
_Static_assert(sizeof(manekey_its_owner) == 20, "M33 ITS callback ABI");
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
int manekey_mg24_its_bind(const manekey_its_owner *owner) {
  if (!thread_context() || busy) return 0;
  if (owner != NULL && (bound.context != NULL || owner->context == NULL ||
      owner->set == NULL || owner->get == NULL || owner->size == NULL || owner->remove == NULL)) return 0;
  bound = owner == NULL ? (manekey_its_owner){0} : *owner;
  return 1;
}
static int enter(void) {
  if (!thread_context()) return 0;
#if defined(MANEKEY_MG24_RTOS_CANDIDATE)
  int acquired;
  if (!manekey_mg24_rtos_storage_scope_enter(&acquired)) return 0;
  if (busy || bound.context == NULL) {
    (void)manekey_mg24_rtos_storage_scope_leave(acquired);
    return 0;
  }
  rtos_acquired = acquired;
#else
  if (busy || bound.context == NULL) return 0;
#endif
  busy = 1;
  return 1;
}
static psa_status_t leave(psa_status_t result) {
  busy = 0;
#if defined(MANEKEY_MG24_RTOS_CANDIDATE)
  if (!manekey_mg24_rtos_storage_scope_leave(rtos_acquired)) return PSA_ERROR_STORAGE_FAILURE;
#endif
  return result;
}
static void clear(void *data, size_t size) {
  volatile uint8_t *out = data;
  for (size_t i = 0; i < size; ++i) out[i] = 0;
}
ITS_INTERNAL psa_status_t psa_its_set(psa_storage_uid_t uid, uint32_t size,
                         const void *data, psa_storage_create_flags_t flags) {
  if (uid == 0) return PSA_ERROR_INVALID_HANDLE;
  if (flags != 0) return PSA_ERROR_NOT_SUPPORTED;
  if (data == NULL && size != 0) return PSA_ERROR_INVALID_ARGUMENT;
#if PTRDIFF_MAX < UINT32_MAX
  if (size > PTRDIFF_MAX) return PSA_ERROR_INVALID_ARGUMENT;
#endif
  if (!enter()) return PSA_ERROR_STORAGE_FAILURE;
  return leave(bound.set(bound.context, uid, data, size, flags));
}
ITS_INTERNAL psa_status_t psa_its_get(psa_storage_uid_t uid, uint32_t offset, uint32_t size,
                         void *data, size_t *actual) {
  if (actual == NULL || (data == NULL && size != 0))
    return PSA_ERROR_INVALID_ARGUMENT;
#if PTRDIFF_MAX < UINT32_MAX
  if (size > PTRDIFF_MAX) return PSA_ERROR_INVALID_ARGUMENT;
#endif
  *actual = 0;
  clear(data, size);
  if (uid == 0) return PSA_ERROR_INVALID_HANDLE;
  if (size > UINT32_MAX - offset) return PSA_ERROR_INVALID_ARGUMENT;
  if (!enter()) return PSA_ERROR_STORAGE_FAILURE;
  psa_status_t status = bound.get(bound.context, uid, offset, data, size);
  if (status == PSA_SUCCESS) *actual = size;
  else clear(data, size);
#if defined(MANEKEY_MG24_RTOS_CANDIDATE)
  status = leave(status);
  if (status != PSA_SUCCESS) { *actual = 0; clear(data, size); }
  return status;
#else
  return leave(status);
#endif
}
ITS_INTERNAL psa_status_t psa_its_get_info(psa_storage_uid_t uid, struct psa_storage_info_t *info) {
  if (info == NULL) return PSA_ERROR_INVALID_ARGUMENT;
  *info = (struct psa_storage_info_t){0};
  if (uid == 0) return PSA_ERROR_INVALID_HANDLE;
  if (!enter()) return PSA_ERROR_STORAGE_FAILURE;
  size_t size = 0;
  psa_status_t status = bound.size(bound.context, uid, &size);
  if (status == PSA_SUCCESS && size > UINT32_MAX) status = PSA_ERROR_DATA_CORRUPT;
  if (status == PSA_SUCCESS) info->size = (uint32_t)size;
#if defined(MANEKEY_MG24_RTOS_CANDIDATE)
  status = leave(status);
  if (status != PSA_SUCCESS) *info = (struct psa_storage_info_t){0};
  return status;
#else
  return leave(status);
#endif
}
ITS_INTERNAL psa_status_t psa_its_remove(psa_storage_uid_t uid) {
  if (uid == 0) return PSA_ERROR_INVALID_HANDLE;
  if (!enter()) return PSA_ERROR_STORAGE_FAILURE;
  return leave(bound.remove(bound.context, uid));
}

#if defined(MANEKEY_MG24_RTOS_CANDIDATE)
#undef psa_its_set
#undef psa_its_get
#undef psa_its_get_info
#undef psa_its_remove
enum its_operation { ITS_SET, ITS_GET, ITS_INFO, ITS_REMOVE };
struct its_request {
  enum its_operation operation;
  psa_storage_uid_t uid;
  uint32_t offset, size;
  psa_storage_create_flags_t flags;
  const void *input;
  void *output;
  size_t *actual;
  struct psa_storage_info_t *info;
  psa_status_t status;
};
enum { ITS_TRANSFER_BYTES = 4096 };
static atomic_bool its_slot_claimed;
static struct its_request its_slot;
static size_t its_actual;
static struct psa_storage_info_t its_info;
static uint8_t its_buffer[ITS_TRANSFER_BYTES] __attribute__((section(".ble_context"), aligned(8)));
static struct its_request *its_claim(enum its_operation operation) {
  bool expected = false;
  if (!atomic_compare_exchange_strong_explicit(&its_slot_claimed, &expected, true,
      memory_order_acq_rel, memory_order_acquire)) return NULL;
  its_slot = (struct its_request){.operation = operation, .status = PSA_ERROR_STORAGE_FAILURE};
  its_actual = 0; its_info = (struct psa_storage_info_t){0};
  return &its_slot;
}
static void its_release(void) {
  clear(its_buffer, sizeof(its_buffer));
  its_slot = (struct its_request){0};
  its_actual = 0; its_info = (struct psa_storage_info_t){0};
  atomic_store_explicit(&its_slot_claimed, false, memory_order_release);
}
static void its_execute(void *context) {
  struct its_request *r = context;
  switch (r->operation) {
    case ITS_SET: r->status = scoped_its_set(r->uid, r->size, r->input, r->flags); break;
    case ITS_GET: r->status = scoped_its_get(r->uid, r->offset, r->size, r->output, r->actual); break;
    case ITS_INFO: r->status = scoped_its_get_info(r->uid, r->info); break;
    case ITS_REMOVE: r->status = scoped_its_remove(r->uid); break;
  }
}
psa_status_t psa_its_set(psa_storage_uid_t uid, uint32_t size, const void *data,
                         psa_storage_create_flags_t flags) {
  if (uid == 0) return PSA_ERROR_INVALID_HANDLE;
  if (flags != 0) return PSA_ERROR_NOT_SUPPORTED;
  if (data == NULL && size != 0) return PSA_ERROR_INVALID_ARGUMENT;
#if PTRDIFF_MAX < UINT32_MAX
  if (size > PTRDIFF_MAX) return PSA_ERROR_INVALID_ARGUMENT;
#endif
  if (size > sizeof(its_buffer)) return PSA_ERROR_INVALID_ARGUMENT;
  struct its_request *r = its_claim(ITS_SET);
  if (r == NULL) return PSA_ERROR_STORAGE_FAILURE;
  if (size != 0) memcpy(its_buffer, data, size);
  r->uid = uid; r->size = size; r->input = its_buffer; r->flags = flags;
  psa_status_t status = manekey_mg24_rtos_storage_call(its_execute, r) ? r->status : PSA_ERROR_STORAGE_FAILURE;
  its_release(); return status;
}
psa_status_t psa_its_get(psa_storage_uid_t uid, uint32_t offset, uint32_t size, void *data, size_t *actual) {
  if (actual == NULL || (data == NULL && size != 0)) return PSA_ERROR_INVALID_ARGUMENT;
#if PTRDIFF_MAX < UINT32_MAX
  if (size > PTRDIFF_MAX) return PSA_ERROR_INVALID_ARGUMENT;
#endif
  *actual = 0;
  clear(data, size);
  if (uid == 0) return PSA_ERROR_INVALID_HANDLE;
  if (size > UINT32_MAX - offset) return PSA_ERROR_INVALID_ARGUMENT;
  if (size > sizeof(its_buffer)) return PSA_ERROR_INVALID_ARGUMENT;
  struct its_request *r = its_claim(ITS_GET);
  if (r == NULL) return PSA_ERROR_STORAGE_FAILURE;
  r->uid = uid; r->offset = offset; r->size = size; r->output = its_buffer; r->actual = &its_actual;
  psa_status_t status = manekey_mg24_rtos_storage_call(its_execute, r) ? r->status : PSA_ERROR_STORAGE_FAILURE;
  if (status == PSA_SUCCESS) { if (size != 0) memcpy(data, its_buffer, size); *actual = its_actual; }
  its_release(); return status;
}
psa_status_t psa_its_get_info(psa_storage_uid_t uid, struct psa_storage_info_t *info) {
  if (info == NULL) return PSA_ERROR_INVALID_ARGUMENT;
  *info = (struct psa_storage_info_t){0};
  if (uid == 0) return PSA_ERROR_INVALID_HANDLE;
  struct its_request *r = its_claim(ITS_INFO);
  if (r == NULL) return PSA_ERROR_STORAGE_FAILURE;
  r->uid = uid; r->info = &its_info;
  psa_status_t status = manekey_mg24_rtos_storage_call(its_execute, r) ? r->status : PSA_ERROR_STORAGE_FAILURE;
  if (status == PSA_SUCCESS) *info = its_info;
  its_release(); return status;
}
psa_status_t psa_its_remove(psa_storage_uid_t uid) {
  if (uid == 0) return PSA_ERROR_INVALID_HANDLE;
  struct its_request *r = its_claim(ITS_REMOVE);
  if (r == NULL) return PSA_ERROR_STORAGE_FAILURE;
  r->uid = uid;
  psa_status_t status = manekey_mg24_rtos_storage_call(its_execute, r) ? r->status : PSA_ERROR_STORAGE_FAILURE;
  its_release(); return status;
}
#endif
