#ifndef MANEKEY_MG24_RTOS_CANDIDATE
#error "MG24 RTOS schedule is an unqualified candidate"
#endif
#include "composite_rtos_schedule.h"

enum { REJECT = 0x21, BOOT_TIMEOUT_SECONDS = 30 };
static _Atomic(struct manekey_mg24_rtos_schedule *) bound;
static atomic_bool started;

int manekey_mg24_rtos_schedule_bind(struct manekey_mg24_rtos_schedule *s) {
    if (s == NULL || s->worker == NULL || s->ble == NULL || s->ble->runtime == NULL
        || s->sender == NULL || s->gate_attr == NULL || s->mutex_attr == NULL
        || s->thread_attr == NULL || s->worker_ticks == 0 || s->loop_ticks == 0
        || s->clock == NULL || s->clock_owner == NULL || s->crypto_init == NULL || s->crypto_owner == NULL
        || s->ble->runtime->register_gatt == NULL || s->ble->runtime->advertising_data == NULL)
        return 0;
    struct manekey_mg24_rtos_schedule *empty = NULL;
    return atomic_compare_exchange_strong_explicit(&bound, &empty, s,
        memory_order_release, memory_order_relaxed);
}

uint32_t manekey_mg24_rtos_schedule_run(void *table, manekey_mg24_worker_turn turn, void *owner) {
    struct manekey_mg24_rtos_schedule *s = atomic_load_explicit(&bound, memory_order_acquire);
    bool expected = false;
    if (s == NULL || table == NULL || turn == NULL || owner == NULL
        || !atomic_compare_exchange_strong_explicit(&started, &expected, true,
            memory_order_acq_rel, memory_order_acquire)) return REJECT;
    s->sender->worker = s->worker;
    s->sender->table = table;
    s->sender->reservation = s->worker;
    s->sender->begin = manekey_mg24_rtos_reserve;
    s->sender->end = manekey_mg24_rtos_unreserve;
    if (manekey_mg24_rtos_bootstrap(s->worker, s->ble, table, turn, owner,
        s->worker_ticks, s->gate_attr, s->mutex_attr, s->thread_attr,
        s->crypto_init, s->crypto_owner) != 0) return REJECT;
    uint32_t frequency = osKernelGetTickFreq();
    if (frequency == 0 || frequency > UINT32_MAX / BOOT_TIMEOUT_SECONDS) {
        manekey_mg24_rtos_fault(s->worker);
        return REJECT;
    }
    uint32_t boot_start = osKernelGetTickCount();
    uint32_t boot_timeout = frequency * BOOT_TIMEOUT_SECONDS;
    for (;;) {
        uint32_t ready = manekey_mg24_rtos_ready(s->worker);
        if (ready == 0) {
            if ((uint32_t)(osKernelGetTickCount() - boot_start) >= boot_timeout) {
                manekey_mg24_rtos_fault(s->worker);
                return REJECT;
            }
            if (osDelay(s->loop_ticks) == osOK) continue;
            manekey_mg24_rtos_fault(s->worker);
            return REJECT;
        }
        if (ready != 1) return REJECT;
        uint32_t sent = manekey_mg24_rtos_send_active(s->sender, s->ble->runtime);
        if (sent > 1 || manekey_mg24_rtos_uart_turn(s->worker, table,
                s->clock(s->clock_owner)) != 0 || osDelay(s->loop_ticks) != osOK) {
            manekey_mg24_rtos_fault(s->worker);
            return REJECT;
        }
    }
}
