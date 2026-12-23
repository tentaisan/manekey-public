#ifndef MANEKEY_MG24_BLE_BOARD_STARTUP_H
#define MANEKEY_MG24_BLE_BOARD_STARTUP_H
#include "ble_runtime.h"
enum manekey_mg24_board_stage {
    MG24_BOARD_COLD, MG24_BOARD_HFXO_IRQ, MG24_BOARD_HFXO,
    MG24_BOARD_CLOCKS, MG24_BOARD_POWER, MG24_BOARD_TIMER, MG24_BOARD_PA, MG24_BOARD_STACK
};
/* Trusted, exclusive Thread caller only. Before this call, install all RAM
 * vectors/priorities, establish the explicit peripheral/DMA/RAM access plan,
 * initialize PSA and the mask seed, and provide verified board configuration.
 * The final read-only check rejects SDK priority/routing mismatches.
 * This sequence does not grant access, install vectors, initialize media or
 * enter sleep. Failure requires explicit recovery, not reentry. */
sl_status_t manekey_mg24_ble_board_start(struct manekey_mg24_ble_runtime *runtime,
                                       enum manekey_mg24_board_stage *stage);
/* Setup candidate only: clocks/power/timer, without PA or Bluetooth start.
 * Caller must independently qualify vectors, ownership and timer progress. */
sl_status_t manekey_mg24_setup_clock_start(enum manekey_mg24_board_stage *stage);
/* Continue exactly once after successful setup_clock_start. */
sl_status_t manekey_mg24_ble_board_start_after_clock(struct manekey_mg24_ble_runtime *runtime,
                                                    enum manekey_mg24_board_stage *stage);
/* `runtime` is first so the same pointer can be used by the TZ BLE adapter. */
struct manekey_mg24_tz_board {
    struct manekey_mg24_ble_runtime runtime;
    enum manekey_mg24_board_stage stage;
};
uint32_t manekey_mg24_tz_board_start(void *context);
#if defined(MANEKEY_MG24_TZ_LAYOUT_CANDIDATE)
uint32_t manekey_mg24_tz_clock_prepare(void);
void *manekey_mg24_tz_board_owner(void);
void *manekey_mg24_tz_ble_owner(void);
#endif
#endif
