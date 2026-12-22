#ifndef MANEKEY_MG24_TZ_NS_RNG_CANDIDATE_H
#define MANEKEY_MG24_TZ_NS_RNG_CANDIDATE_H
#include <stdint.h>
struct manekey_mg24_tz_rng_request { uint32_t address, length; };
/* Bind once before PSA initialization. The gateway and admitted NS window
 * must remain valid; this is an offline candidate, not an entropy source. */
int manekey_mg24_tz_ns_rng_bind(uint32_t (*gateway)(uint32_t));
#endif
