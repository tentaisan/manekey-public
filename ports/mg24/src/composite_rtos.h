#ifndef MANEKEY_MG24_COMPOSITE_RTOS_H
#define MANEKEY_MG24_COMPOSITE_RTOS_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cmsis_os2.h"

/* Candidate only: caller owns all storage until a qualified shutdown. */
typedef uint32_t (*manekey_mg24_worker_turn)(void *);
struct manekey_mg24_rtos_worker {
    atomic_uint state;
    atomic_bool enabled;
    osMutexId_t gate;
    osMutexId_t lock;
    osThreadId_t thread;
    manekey_mg24_worker_turn turn;
    void *owner;
    uint32_t period_ticks;
    atomic_uint init_state;
    uint32_t (*init)(void *);
    void *init_owner;
    atomic_uint storage_call_state;
    void (*storage_call)(void *);
    void *storage_call_context;
};

/* Zero-initialize once. attrs and their static control/stack storage must
 * remain valid under the RTOS implementation's lifetime contract. */
int manekey_mg24_rtos_start(struct manekey_mg24_rtos_worker *worker,
    manekey_mg24_worker_turn turn, void *owner, uint32_t period_ticks,
    const osMutexAttr_t *gate_attr, const osMutexAttr_t *mutex_attr, const osThreadAttr_t *thread_attr);
/* Run once on the worker stack after storage binding, before BLE startup. */
int manekey_mg24_rtos_initialize(struct manekey_mg24_rtos_worker *worker,
    uint32_t (*init)(void *), void *owner);
/* Enable exactly once after storage, event binding and required SDK setup. */
int manekey_mg24_rtos_enable(struct manekey_mg24_rtos_worker *worker);
/* 0: boot pending, 1: ready, other: fault or invalid worker. */
uint32_t manekey_mg24_rtos_ready(struct manekey_mg24_rtos_worker *worker);
/* SDK reservation excludes frontend/worker turns but not SDK persistence.
 * A caller retaining the reservation must stop on an unknown completion. */
uint32_t manekey_mg24_rtos_reserve(void *worker);
uint32_t manekey_mg24_rtos_reserve_wait(void *worker);
uint32_t manekey_mg24_rtos_unreserve(void *worker);
int manekey_mg24_rtos_enter_reserved(struct manekey_mg24_rtos_worker *worker);
int manekey_mg24_rtos_leave_reserved(struct manekey_mg24_rtos_worker *worker);
int manekey_mg24_rtos_enter(struct manekey_mg24_rtos_worker *worker);
int manekey_mg24_rtos_leave(struct manekey_mg24_rtos_worker *worker);
void manekey_mg24_rtos_fault(struct manekey_mg24_rtos_worker *worker);
/* SDK persistence callbacks may be on the current owner task or on another
 * task needed by an in-flight BGAPI command. Never wait for this acquisition. */
int manekey_mg24_rtos_storage_enter(struct manekey_mg24_rtos_worker *worker, int *acquired);
int manekey_mg24_rtos_storage_leave(struct manekey_mg24_rtos_worker *worker, int acquired);
/* Bind before starting the SDK; never replace while callbacks can run. */
int manekey_mg24_rtos_storage_bind(struct manekey_mg24_rtos_worker *worker);
int manekey_mg24_rtos_storage_is_bound(void);
/* Synchronous one-slot handoff. context and every pointer used by call must
 * remain valid even if the caller is externally terminated. Once admitted,
 * never return without worker completion; failure retains the slot. */
int manekey_mg24_rtos_storage_call(void (*call)(void *), void *context);
int manekey_mg24_rtos_storage_scope_enter(int *acquired);
int manekey_mg24_rtos_storage_scope_leave(int acquired);
void manekey_mg24_rtos_storage_scope_fault(void);
_Noreturn void manekey_mg24_rtos_storage_scope_fail_stop(void);
uint32_t manekey_mg24_rtos_deliver(struct manekey_mg24_rtos_worker *worker,
    void *table, const void *event, const uint8_t *payload, size_t length,
    const void *handles);
uint32_t manekey_mg24_rtos_tick(struct manekey_mg24_rtos_worker *worker,
    void *table, uint8_t connection, uint16_t characteristic);
uint32_t manekey_mg24_rtos_uart_turn(struct manekey_mg24_rtos_worker *worker,
    void *table, uint64_t now);

#endif
