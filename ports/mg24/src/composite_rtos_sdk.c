/* Minimal offline candidate for the generated SDK startup/event hooks.
 * Generator contributions, startup ordering and retained stack are unqualified. */
#ifndef MANEKEY_MG24_RTOS_CANDIDATE
#error "MG24 RTOS SDK hooks require explicit candidate selection"
#endif
#include "composite_rtos_ble.h"
#include "sl_bt_stack_init.h"

__asm__(".global __ManeKeyRtosUnqualified\n.equ __ManeKeyRtosUnqualified, 1");

static void stop(void) {
    for (;;) { }
}

void sl_bt_init(void) {
    if (!manekey_mg24_rtos_storage_is_bound() || !manekey_mg24_rtos_ble_is_bound()) stop();
    if (sl_bt_stack_init() != SL_STATUS_OK) stop();
}

void sl_bt_process_event(sl_bt_msg_t *event) {
    if (event == NULL || !manekey_mg24_rtos_ble_is_bound()) stop();
    sl_bt_on_event(event);
}
