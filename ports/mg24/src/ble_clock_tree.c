/***************************************************************************//**
 * @file
 * @brief Device initialization for clocks.
 *******************************************************************************
 * # License
 * <b>Copyright 2019 Silicon Laboratories Inc. www.silabs.com</b>
 *******************************************************************************
 *
 * SPDX-License-Identifier: Zlib
 *
 * The licensor of this software is Silicon Laboratories Inc.
 *
 * This software is provided 'as-is', without any express or implied
 * warranty. In no event will the authors be held liable for any damages
 * arising from the use of this software.
 *
 * Permission is granted to anyone to use this software for any purpose,
 * including commercial applications, and to alter it and redistribute it
 * freely, subject to the following restrictions:
 *
 * 1. The origin of this software must not be misrepresented; you must not
 *    claim that you wrote the original software. If you use this software
 *    in a product, an acknowledgment in the product documentation would be
 *    appreciated but is not required.
 * 2. Altered source versions must be plainly marked as such, and must not be
 *    misrepresented as being the original software.
 * 3. This notice may not be removed or altered from any source distribution.
 *
 ******************************************************************************/
/* ManeKey adapted the Series 2 clock-selection sequence for the XIAO MG24.
 * Changes include fixed HFXO and LFRCO choices, separate Secure ownership,
 * and configuration readback. The adapted SDK sequence retains Zlib terms.
 * Original ManeKey integration follows the port license.
 * Gecko SDK bff5d377bd6f08bb1da54a1c91647da595b02f25:
 * platform/service/device_init/template/sl_device_init_clocks.c.jinja
 */

#include "ble_clock_access.h"
#include "em_cmu.h"
#include "sl_device_init_hfxo_config.h"
#include "sl_status.h"

#if defined(MANEKEY_MG24_TZ_NS_SECURE_EM4_OWNER) && !defined(MANEKEY_MG24_TZ_LAYOUT_CANDIDATE)
#error "split clock ownership is a TrustZone offline candidate only"
#endif
#if defined(MANEKEY_MG24_TZ_NS_SECURE_CLOCK_OWNER) && \
    (!defined(MANEKEY_MG24_TZ_LAYOUT_CANDIDATE) || !defined(MANEKEY_MG24_TZ_NS_SECURE_EM4_OWNER))
#error "Secure-owned clock tree is an explicitly gated TrustZone offline candidate"
#endif

sl_status_t manekey_mg24_ble_clock_tree_init(void) {
#if defined(MANEKEY_MG24_TZ_NS_SECURE_CLOCK_OWNER)
    /* Offline split: Secure boot must establish and protect the full clock
     * tree before NS starts. The checks below are not ownership proof. */
    __asm__(".global __ManeKeyTzSplitClockUnqualified\n.equ __ManeKeyTzSplitClockUnqualified, 1");
#else
    /* Board choices corresponding to the pinned SDK device-init clock template:
     * HFXO without DPLL/HFRCO override, LFRCO without an assumed LFXO component.
     * Use the SDK selection macros, including its safe wait-state transition. */
    CMU_CLOCK_SELECT_SET(SYSCLK, HFXO);
#if defined(_CMU_EM01GRPACLKCTRL_MASK)
    CMU_CLOCK_SELECT_SET(EM01GRPACLK, HFXO);
#endif
#if defined(_CMU_EM01GRPBCLKCTRL_MASK)
    CMU_CLOCK_SELECT_SET(EM01GRPBCLK, HFXO);
#endif
#if defined(_CMU_EM01GRPCCLKCTRL_MASK)
    CMU_CLOCK_SELECT_SET(EM01GRPCCLK, HFXO);
#endif
    CMU_CLOCK_SELECT_SET(EM23GRPACLK, LFRCO);
#if !defined(MANEKEY_MG24_TZ_NS_SECURE_EM4_OWNER)
    CMU_CLOCK_SELECT_SET(EM4GRPACLK, LFRCO);
#else
    /* Secure owns this selection before NS boot and must protect every alias.
     * Other clock gates and oscillator access remain unqualified. */
    __asm__(".global __ManeKeyTzSplitClockUnqualified\n.equ __ManeKeyTzSplitClockUnqualified, 1");
#endif
    CMU_CLOCK_SELECT_SET(SYSRTC, LFRCO);
    CMU_CLOCK_SELECT_SET(WDOG0, LFRCO);
#if WDOG_COUNT > 1
    CMU_CLOCK_SELECT_SET(WDOG1, LFRCO);
#endif
#endif
    return (CMU_ClockSelectGet(cmuClock_SYSCLK) == cmuSelect_HFXO
            && CMU_ClockFreqGet(cmuClock_HCLK) == SL_DEVICE_INIT_HFXO_FREQ)
        ? SL_STATUS_OK : SL_STATUS_INVALID_CONFIGURATION;
}

#if defined(MANEKEY_MG24_TZ_SECURE_CLOCK)
/* Offline Secure bootstrap only: readback is necessary, not proof of
 * oscillator frequency, exclusive ownership, or behavior after handoff. */
sl_status_t manekey_mg24_tz_burtc_gate_candidate(void) {
    CMU_ClockEnable(cmuClock_BURTC, true);
    return ((CMU->CLKEN0 & CMU_CLKEN0_BURTC) != 0
            && CMU_ClockSelectGet(cmuClock_EM4GRPACLK) == cmuSelect_LFRCO)
        ? SL_STATUS_OK : SL_STATUS_INVALID_CONFIGURATION;
}
#endif

/* Candidate observation after the SDK board clock tree has been initialized.
 * Zero is failure; this is a register/SDK calculation, not a baud measurement. */
uint32_t manekey_mg24_ble_usart_clock_hz(void) {
    if (CMU_ClockSelectGet(cmuClock_SYSCLK) != cmuSelect_HFXO
        || CMU_ClockFreqGet(cmuClock_HCLK) != SL_DEVICE_INIT_HFXO_FREQ) return 0;
    return CMU_ClockFreqGet(cmuClock_USART0);
}
