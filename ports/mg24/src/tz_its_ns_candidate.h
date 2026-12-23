#ifndef MANEKEY_MG24_TZ_ITS_NS_CANDIDATE_H
#define MANEKEY_MG24_TZ_ITS_NS_CANDIDATE_H
#include "its_bridge.h"
#include <stdint.h>
/* Offline candidate: retained owner, Thread-only serialization and gateway
 * lifetime must be enforced by its caller. It does not establish isolation. */
typedef struct {
  uint32_t operation, uid_low, uid_high, offset, address, length, result_address, flags;
} manekey_mg24_tz_its_call;
typedef struct {
  int32_t (*gateway)(uint32_t);
  manekey_mg24_tz_its_call call;
  uint32_t result;
  int active;
} manekey_mg24_tz_its_ns;
int manekey_mg24_tz_its_ns_owner(manekey_mg24_tz_its_ns *, int32_t (*)(uint32_t), manekey_its_owner *);
#endif
