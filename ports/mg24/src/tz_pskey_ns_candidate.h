#ifndef MANEKEY_MG24_TZ_PSKEY_NS_CANDIDATE_H
#define MANEKEY_MG24_TZ_PSKEY_NS_CANDIDATE_H

#include "pskey_bridge.h"

/* Offline candidate only. The gateway must validate attribution and serialize
 * access against the NS CPU, other bus masters and the media owner. */
typedef struct {
  uint32_t operation, key, max_key, address, length, result_address;
} manekey_mg24_tz_pskey_call;

typedef struct {
  uint32_t (*gateway)(uint32_t descriptor);
  manekey_mg24_tz_pskey_call call;
  uint32_t result;
  int active;
} manekey_mg24_tz_pskey_ns;

/* The context must remain at a stable NS address, and all SDK calls must be
 * serialized. The returned table and context must not be used in production
 * until the gateway, DMA exclusion, fault handling and media are qualified. */
int manekey_mg24_tz_pskey_ns_owner(manekey_mg24_tz_pskey_ns *context,
                                    uint32_t (*gateway)(uint32_t),
                                    manekey_pskey_owner *owner);
#endif
