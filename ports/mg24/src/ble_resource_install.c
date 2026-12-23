#include "em_device.h"
#include "ble_resources.h"
#include "ble_vectors.h"
_Static_assert(SMU_BASE == SMU_S_BASE, "Attribution owner must use Secure SMU alias");

static int started;
int manekey_mg24_ble_resources_install(void) {
    if (started || __get_IPSR() != 0 || __get_PRIMASK() != 1
        || __get_CONTROL() != 0 || __get_BASEPRI() != 0 || __get_FAULTMASK() != 0
        || !manekey_mg24_ble_vectors_ready() || SAU->TYPE != 8 || SAU->CTRL != 0
        || SMU->STATUS != 0 || SMU->M33CTRL != 0
        || (SysTick->CTRL & SysTick_CTRL_ENABLE_Msk) != 0) return 0;
    for (unsigned i = 0; i < 4; ++i)
        if (NVIC->ISER[i] != 0 || NVIC->ITNS[i] != 0) return 0;
    uint32_t rnr = SAU->RNR, enabled = 0;
    for (unsigned i = 0; i < 8; ++i) {
        SAU->RNR = i;
        enabled |= SAU->RLAR & SAU_RLAR_ENABLE_Msk;
    }
    SAU->RNR = rnr;
    if (enabled) return 0;
    const uint32_t secure[2] = {SMU->PPUSATD0, SMU->PPUSATD1};
    struct manekey_mg24_ble_resources plan;
#ifdef MANEKEY_MG24_COMPOSITE_TURN
    /* Composite boot installed the DMA fence before starting the SE owner. */
    if (!manekey_mg24_ble_resources_build_fenced(&plan, secure, SMU->BMPUSATD0)) return 0;
#else
    if (!manekey_mg24_ble_resources_build(&plan, secure, SMU->BMPUSATD0)) return 0;
#endif
    started = 1; // No retry after the first attribution write, including readback failure.
    for (unsigned i = 0; i < 8; ++i) {
        SAU->RNR = i;
        SAU->RBAR = plan.windows[i].first;
        SAU->RLAR = (plan.windows[i].last & SAU_RLAR_LADDR_Msk) | SAU_RLAR_ENABLE_Msk;
        if (SAU->RBAR != plan.windows[i].first
            || SAU->RLAR != ((plan.windows[i].last & SAU_RLAR_LADDR_Msk) | SAU_RLAR_ENABLE_Msk))
            return 0;
    }
    SAU->RNR = rnr;
    SMU->PPUSATD0_CLR = secure[0] & ~plan.secure_peripherals[0];
    SMU->PPUSATD1_CLR = secure[1] & ~plan.secure_peripherals[1];
    __DSB(); __ISB();
    if (SMU->PPUSATD0 != plan.secure_peripherals[0]
        || SMU->PPUSATD1 != plan.secure_peripherals[1]
        || SMU->BMPUSATD0 != plan.secure_bus_masters || SMU->STATUS != 0) return 0;
    SAU->CTRL = SAU_CTRL_ENABLE_Msk;
    __DSB(); __ISB();
    return SAU->CTRL == SAU_CTRL_ENABLE_Msk;
}
