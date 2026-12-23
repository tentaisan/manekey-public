#include "ble_radio_stop.h"
#include "rail.h"
_Static_assert(RAIL_RAC_STATE_OFF == 0 && RAIL_RAC_STATE_SHUTDOWN == 13,
               "Unexpected RAC state values for the radio shutdown check");
_Static_assert((AES_IF_FETCHERSTOPPED | AES_IF_PUSHERSTOPPED) == 0x12
               && (AES_IF_FETCHERERROR | AES_IF_PUSHERERROR) == 0x24,
               "Independent supervisor AES masks changed");
#if defined(__arm__)
#include "em_device.h"
_Static_assert(offsetof(SMU_TypeDef, PPUSATD0) == 0x60
               && offsetof(SMU_TypeDef, PPUSATD1) == 0x64
               && offsetof(CMU_TypeDef, CLKEN0) == 0x64
               && offsetof(AES_TypeDef, STATUS) == 0x3c
               && offsetof(AES_TypeDef, IF) == 0x28,
               "Independent supervisor register addresses changed");
static int stop_context(void) { return __get_IPSR() == 0 && __get_PRIMASK() == 1; }
static void stop_observe(uint32_t values[3]) {
    CMU_NS->CLKEN0_SET = CMU_CLKEN0_RADIOAES;
    __DSB();
    /* Fixed SDK revA1 RAC_NS_register/field metadata: STATUS at +0xc,
     * STATE[27:24], TXENS[30], RXENS[31]. Read-only; no register acknowledgement. */
    values[0] = *(volatile uint32_t *)0xb802000cu;
    values[1] = RADIOAES_NS->STATUS;
    values[2] = RADIOAES_NS->IF;
}
#endif
/* Pinned stack getter forwards to ll_radioGetContextHandle. */
extern RAIL_Handle_t BTLE_LL_GetRadioHandle(void);

int manekey_mg24_ble_radio_stop(volatile uint32_t observation[4]) {
    if (observation == NULL || !stop_context() || !RAIL_IsInitialized()) return 0;
    RAIL_Handle_t handle = BTLE_LL_GetRadioHandle();
    uintptr_t address = (uintptr_t)handle;
#ifdef MANEKEY_MG24_TZ_LAYOUT_CANDIDATE
    if ((address & 3u) != 0 || address < 0x20015000u || address >= 0x20019000u) return 0;
#else
    if ((address & 3u) != 0 || !((address >= 0x20020000u && address < 0x20024000u)
        || (address >= 0x20038000u && address < 0x2003c000u))) return 0;
#endif
    RAIL_Idle(handle, RAIL_IDLE_ABORT, false);
    for (unsigned i = 0; i < 1024; ++i) {
        uint32_t state = RAIL_GetRadioState(handle), values[3];
        stop_observe(values);
        observation[0] = state;
        for (unsigned j = 0; j < 3; ++j) observation[j + 1] = values[j];
        const uint32_t stopped_mask = AES_IF_FETCHERSTOPPED | AES_IF_PUSHERSTOPPED;
        uint32_t stopped = values[2] & stopped_mask;
        if (state == RAIL_RF_STATE_IDLE && (values[0] & 0xcf000000u) == 0
            && values[1] == 0 && (values[2] & (AES_IF_FETCHERERROR | AES_IF_PUSHERERROR)) == 0
            && (stopped == 0 || stopped == stopped_mask)) return 1;
    }
    return 0;
}
