#ifndef MANEKEY_MG24_TZ_LAYOUT_CANDIDATE
#error "MG24 TrustZone platform is an unqualified offline candidate"
#endif
#include "ble_board_startup.h"
#include "composite_tz_ble.h"
#include <stdatomic.h>
#include <string.h>

/* These owners must be placed in Secure RAM by the final linker. */
static struct manekey_mg24_tz_board board __attribute__((section(".ble_context")));
static struct manekey_mg24_tz_ble adapter __attribute__((section(".ble_context")));
static atomic_uint claimed;


uint32_t manekey_mg24_tz_clock_prepare(void) {
    unsigned expected = 0;
    if (!atomic_compare_exchange_strong_explicit(&claimed, &expected, 1,
            memory_order_acquire, memory_order_relaxed)) return SL_STATUS_INVALID_STATE;
    memset(&board, 0, sizeof(board));
    memset(&adapter, 0, sizeof(adapter));
    return manekey_mg24_setup_clock_start(&board.stage);
}

void *manekey_mg24_tz_board_owner(void) { return &board; }
void *manekey_mg24_tz_ble_owner(void) { return &adapter; }
