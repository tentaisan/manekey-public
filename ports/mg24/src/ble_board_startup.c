#include "ble_board_startup.h"
#include "ble_vectors.h"
#include <stddef.h>
#if defined(__arm__)
#include "sl_hfxo_manager.h"
#include "sl_device_init_hfxo.h"
#include "sl_power_manager.h"
#include "pa_conversions_efr32.h"
#endif
/* Declarations matching the fixed Gecko SDK signatures. */
extern void sl_hfxo_manager_init_hardware(void);
extern sl_status_t sl_device_init_hfxo(void);
extern sl_status_t sl_power_manager_init(void);
extern sl_status_t sl_hfxo_manager_init(void);
extern void sl_rail_util_pa_init(void);
extern sl_status_t manekey_mg24_ble_clock_tree_init(void);
#if defined(MANEKEY_MG24_TZ_NS_SECURE_CLOCK_OWNER) && \
    (!defined(MANEKEY_MG24_TZ_LAYOUT_CANDIDATE) || !defined(MANEKEY_MG24_TZ_NS_SECURE_EM4_OWNER))
#error "Secure-owned HFXO is a TrustZone offline candidate only"
#endif

static sl_status_t board_hfxo_init(void) {
#if defined(MANEKEY_MG24_TZ_NS_SECURE_CLOCK_OWNER)
    /* Secure startup must initialize HFXO before entering NS. This candidate
     * does not establish or verify that ownership or oscillator isolation. */
    __asm__(".global __ManeKeyTzSplitClockUnqualified\n.equ __ManeKeyTzSplitClockUnqualified, 1");
    return SL_STATUS_OK;
#else
    return sl_device_init_hfxo();
#endif
}
#if defined(MANEKEY_MG24_TZ_LAYOUT_CANDIDATE) && defined(MANEKEY_MG24_GATT_PROFILE_RUNTIME)
extern sl_status_t manekey_mg24_ble_register_profile(struct manekey_mg24_gatt_handles *);
extern sl_status_t manekey_mg24_ble_advertising(uint8_t *, size_t *, uint8_t *, size_t *);
extern uint32_t manekey_mg24_ble_ui_start(void);
extern uint32_t manekey_mg24_pskey_open_default(void);
extern uint32_t sli_radioaes_mask;
extern void sli_aes_seed_mask(void);
#endif
#if defined(MANEKEY_MG24_TZ_NS_SOFTWARE_RADIO)
#if !defined(MANEKEY_MG24_TZ_LAYOUT_CANDIDATE)
#error "software-radio trial requires the TrustZone layout candidate"
#endif
/* Trial only: the final NS image must independently reject every hardware
 * RADIOAES path before this bypass can be considered for execution. */
__asm__(".global __ManeKeyTzNsSoftwareRadioUnqualified\n.equ __ManeKeyTzNsSoftwareRadioUnqualified, 1");
#endif

sl_status_t manekey_mg24_setup_clock_start(enum manekey_mg24_board_stage *stage) {
    if (stage == NULL) return SL_STATUS_NULL_POINTER;
    if (*stage != MG24_BOARD_COLD) return SL_STATUS_INVALID_STATE;
    *stage = MG24_BOARD_HFXO_IRQ;
    sl_hfxo_manager_init_hardware();
    *stage = MG24_BOARD_HFXO;
    sl_status_t status = board_hfxo_init();
    if (status != SL_STATUS_OK) return status;
    *stage = MG24_BOARD_CLOCKS;
    status = manekey_mg24_ble_clock_tree_init();
    if (status != SL_STATUS_OK) return status;
    *stage = MG24_BOARD_POWER;
    status = sl_power_manager_init();
    if (status != SL_STATUS_OK) return status;
    *stage = MG24_BOARD_TIMER;
    return sl_hfxo_manager_init();
}

static sl_status_t closed(struct manekey_mg24_ble_runtime *r, sl_status_t status) {
    r->phase = MG24_BLE_FAILED;
    r->connection = UINT8_MAX;
    r->error = status;
    return status;
}
_Static_assert(offsetof(struct manekey_mg24_tz_board, runtime) == 0, "runtime must be first");
uint32_t manekey_mg24_tz_board_start(void *context) {
    struct manekey_mg24_tz_board *board = context;
    if (board == NULL) return SL_STATUS_NULL_POINTER;
#if defined(MANEKEY_MG24_TZ_LAYOUT_CANDIDATE) && defined(MANEKEY_MG24_GATT_PROFILE_RUNTIME)
    if (board->stage != MG24_BOARD_TIMER || board->runtime.phase != MG24_BLE_OFF)
        return SL_STATUS_INVALID_STATE;
#if !defined(MANEKEY_MG24_TZ_NS_SOFTWARE_RADIO)
    if (sli_radioaes_mask != 0) return closed(&board->runtime, SL_STATUS_INVALID_STATE);
#endif
    if (manekey_mg24_pskey_open_default() != 0)
        return closed(&board->runtime, SL_STATUS_FAIL);
#if !defined(MANEKEY_MG24_TZ_NS_SOFTWARE_RADIO)
    sli_aes_seed_mask();
    if (sli_radioaes_mask == 0) return closed(&board->runtime, SL_STATUS_FAIL);
#endif
    board->runtime.register_gatt = manekey_mg24_ble_register_profile;
    board->runtime.advertising_data = manekey_mg24_ble_advertising;
#endif
    sl_status_t status = manekey_mg24_ble_board_start_after_clock(&board->runtime, &board->stage);
    if (status != SL_STATUS_OK) return status;
#if defined(MANEKEY_MG24_TZ_LAYOUT_CANDIDATE) && defined(MANEKEY_MG24_GATT_PROFILE_RUNTIME)
    if (manekey_mg24_ble_ui_start() != 0) return closed(&board->runtime, SL_STATUS_FAIL);
#endif
    return SL_STATUS_OK;
}
sl_status_t manekey_mg24_ble_board_start_after_clock(struct manekey_mg24_ble_runtime *r,
                                                   enum manekey_mg24_board_stage *stage) {
    if (r == NULL || stage == NULL) return SL_STATUS_NULL_POINTER;
    if (r->phase != MG24_BLE_OFF || *stage != MG24_BOARD_TIMER) return SL_STATUS_INVALID_STATE;
    *stage = MG24_BOARD_PA;
    sl_rail_util_pa_init();
    *stage = MG24_BOARD_STACK;
    sl_status_t status = manekey_mg24_ble_start(r);
    if (status != SL_STATUS_OK) return status;
    if (!manekey_mg24_ble_priorities_valid()) return closed(r, SL_STATUS_INVALID_STATE);
    return SL_STATUS_OK;
}
sl_status_t manekey_mg24_ble_board_start(struct manekey_mg24_ble_runtime *r,
                                       enum manekey_mg24_board_stage *stage) {
    if (r == NULL || stage == NULL) return SL_STATUS_NULL_POINTER;
    if (r->phase != MG24_BLE_OFF || *stage != MG24_BOARD_COLD) return SL_STATUS_INVALID_STATE;
    /* Pinned component priorities: hardware -9675, device init, power +1000,
     * then service init -5, followed by PA -9010 and Bluetooth stack init. */
    *stage = MG24_BOARD_HFXO_IRQ;
    sl_hfxo_manager_init_hardware();
    *stage = MG24_BOARD_HFXO;
    sl_status_t status = board_hfxo_init();
    if (status != SL_STATUS_OK) return closed(r, status);
    *stage = MG24_BOARD_CLOCKS;
    status = manekey_mg24_ble_clock_tree_init();
    if (status != SL_STATUS_OK) return closed(r, status);
    *stage = MG24_BOARD_POWER;
    status = sl_power_manager_init();
    if (status != SL_STATUS_OK) return closed(r, status);
    *stage = MG24_BOARD_TIMER;
    status = sl_hfxo_manager_init();
    if (status != SL_STATUS_OK) return closed(r, status);
    return manekey_mg24_ble_board_start_after_clock(r, stage);
}
