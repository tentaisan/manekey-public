#ifndef MANEKEY_MG24_RTOS_SCHEDULE_H
#define MANEKEY_MG24_RTOS_SCHEDULE_H
#include "composite_rtos_bootstrap.h"
#include "composite_rtos_sender.h"

/* All objects, stacks, attributes and callbacks must remain alive across the
 * scheduler call and on any fault. This is not a hardware qualification. */
struct manekey_mg24_rtos_schedule {
    struct manekey_mg24_rtos_worker *worker;
    struct manekey_mg24_rtos_ble *ble;
    struct manekey_mg24_rtos_sender *sender;
    const osMutexAttr_t *gate_attr, *mutex_attr;
    const osThreadAttr_t *thread_attr;
    uint32_t worker_ticks, loop_ticks;
    uint64_t (*clock)(void *);
    void *clock_owner;
    uint32_t (*crypto_init)(void *);
    void *crypto_owner;
};
int manekey_mg24_rtos_schedule_bind(struct manekey_mg24_rtos_schedule *schedule);
uint32_t manekey_mg24_rtos_schedule_run(void *table, manekey_mg24_worker_turn turn, void *owner);
#endif
