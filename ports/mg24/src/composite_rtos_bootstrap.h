#ifndef MANEKEY_MG24_RTOS_BOOTSTRAP_H
#define MANEKEY_MG24_RTOS_BOOTSTRAP_H
#include "composite_rtos_ble.h"

/* Candidate only. Call once from a running privileged task. Keep every object,
 * callback and control/stack allocation alive indefinitely on failure. */
uint32_t manekey_mg24_rtos_bootstrap(struct manekey_mg24_rtos_worker *worker,
    struct manekey_mg24_rtos_ble *ble, void *table, manekey_mg24_worker_turn turn,
    void *owner, uint32_t period_ticks, const osMutexAttr_t *gate_attr,
    const osMutexAttr_t *mutex_attr, const osThreadAttr_t *thread_attr,
    uint32_t (*crypto_init)(void *), void *crypto_owner);
#endif
