/* Only the clock translation unit uses Secure MSC for reversible wait-state
 * configuration. Do not open the entire MSC peripheral to the NS SDK alias. */
#ifndef SL_TRUSTZONE_PERIPHERAL_MSC_S
#define SL_TRUSTZONE_PERIPHERAL_MSC_S 1
#endif
#include "em_device.h"
#if defined(MANEKEY_MG24_TZ_SECURE_CLOCK)
_Static_assert(MSC_BASE == MSC_S_BASE && CMU_BASE == CMU_S_BASE,
               "TZ clock candidate requires Secure MSC and CMU aliases");
#else
_Static_assert(MSC_BASE == MSC_S_BASE && CMU_BASE == CMU_NS_BASE,
               "Clock owner requires Secure MSC and the explicit NS CMU grant");
#endif
