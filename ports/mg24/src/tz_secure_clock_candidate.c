/* Offline composition only. No caller may treat this as qualified startup. */
#include "sl_status.h"
#include <stdint.h>

#if !defined(MANEKEY_MG24_TZ_SECURE_CLOCK_BOOT_OFFLINE)
#error "Secure clock bootstrap is an offline candidate only"
#endif

__asm__(".global __ManeKeyTzSplitClockUnqualified\n.equ __ManeKeyTzSplitClockUnqualified, 1");

extern sl_status_t sl_device_init_hfxo(void);
extern sl_status_t manekey_mg24_ble_clock_tree_init(void);
extern sl_status_t manekey_mg24_tz_burtc_gate_candidate(void);

/* Caller must exclude all interrupts and other bus masters, ensure the SDK
 * accesses Secure aliases, and stop on failure. A partial oscillator setup
 * cannot safely be retried. Separate BURTC, PPU and DMA ownership are not
 * established here. This function is not connected to device boot. */
sl_status_t manekey_mg24_tz_secure_clock_boot_candidate(void) {
    static uint8_t started;
    if (started) return SL_STATUS_INVALID_STATE;
    started = 1;
    sl_status_t status = sl_device_init_hfxo();
    if (status != SL_STATUS_OK) return status;
    status = manekey_mg24_ble_clock_tree_init();
    if (status != SL_STATUS_OK) return status;
    status = manekey_mg24_tz_burtc_gate_candidate();
    if (status != SL_STATUS_OK) return status;
    return SL_STATUS_OK;
}
