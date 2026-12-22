/* Experimental execution owner, not enabled in the Direct product image. */
#ifndef MANEKEY_MG24_RTOS_CANDIDATE
#error "MG24 RTOS owner requires explicit candidate selection"
#endif
#include "composite_rtos.h"

enum { FRESH = 0, CLAIMED = 1, ACTIVE = 2, FAULT = 3 };
enum { REJECT = 0x21 };
enum { INIT_FRESH = 0, INIT_PENDING = 1, INIT_RUNNING = 2, INIT_OK = 3, INIT_FAILED = 4, INIT_CLAIMED = 5 };
enum { CALL_IDLE = 0, CALL_CLAIMED = 1, CALL_PENDING = 2, CALL_RUNNING = 3, CALL_DONE = 4 };
static _Atomic(struct manekey_mg24_rtos_worker *) storage_owner;

extern uint32_t manekey_mg24_ble_deliver(void *, const void *, const uint8_t *, size_t, const void *);
extern uint32_t manekey_mg24_ble_tick(void *, uint8_t, uint16_t);
extern uint32_t manekey_mg24_composite_turn(void *, uint64_t);

static void latch_fault(struct manekey_mg24_rtos_worker *worker) {
    atomic_store_explicit(&worker->state, FAULT, memory_order_release);
}
static int disjoint_mutex_storage(const osMutexAttr_t *a, const osMutexAttr_t *b) {
    if (a->cb_mem == NULL || b->cb_mem == NULL) return 1;
    uintptr_t x = (uintptr_t)a->cb_mem, y = (uintptr_t)b->cb_mem;
    if (a->cb_size == 0 || b->cb_size == 0 || x > UINTPTR_MAX - a->cb_size
        || y > UINTPTR_MAX - b->cb_size) return 0;
    return x + a->cb_size <= y || y + b->cb_size <= x;
}
void manekey_mg24_rtos_fault(struct manekey_mg24_rtos_worker *worker) {
    if (worker != NULL) latch_fault(worker);
}

int manekey_mg24_rtos_enter(struct manekey_mg24_rtos_worker *worker) {
    if (worker == NULL || atomic_load_explicit(&worker->state, memory_order_acquire) != ACTIVE)
        return 0;
    if (osMutexAcquire(worker->gate, osWaitForever) != osOK) {
        latch_fault(worker);
        return 0;
    }
    if (manekey_mg24_rtos_enter_reserved(worker)) return 1;
    if (osMutexRelease(worker->gate) != osOK) latch_fault(worker);
    return 0;
}

int manekey_mg24_rtos_enter_reserved(struct manekey_mg24_rtos_worker *worker) {
    if (worker == NULL || atomic_load_explicit(&worker->state, memory_order_acquire) != ACTIVE
        || osThreadGetId() == NULL || osMutexGetOwner(worker->gate) != osThreadGetId()) return 0;
    if (osMutexAcquire(worker->lock, osWaitForever) != osOK) {
        latch_fault(worker);
        return 0;
    }
    if (atomic_load_explicit(&worker->state, memory_order_acquire) != ACTIVE) {
        if (osMutexRelease(worker->lock) != osOK) latch_fault(worker);
        return 0;
    }
    return 1;
}

int manekey_mg24_rtos_leave(struct manekey_mg24_rtos_worker *worker) {
    int ok = manekey_mg24_rtos_leave_reserved(worker);
    if (worker == NULL) return 0;
    if (osMutexRelease(worker->gate) != osOK) {
        latch_fault(worker);
        return 0;
    }
    return ok;
}

int manekey_mg24_rtos_leave_reserved(struct manekey_mg24_rtos_worker *worker) {
    if (worker == NULL) return 0;
    if (osThreadGetId() == NULL || osMutexGetOwner(worker->gate) != osThreadGetId()) {
        latch_fault(worker);
        return 0;
    }
    if (osMutexRelease(worker->lock) != osOK) {
        latch_fault(worker);
        return 0;
    }
    return atomic_load_explicit(&worker->state, memory_order_acquire) == ACTIVE;
}

static uint32_t reserve(void *context, uint32_t timeout) {
    struct manekey_mg24_rtos_worker *worker = context;
    if (worker == NULL || atomic_load_explicit(&worker->state, memory_order_acquire) != ACTIVE)
        return REJECT;
    osStatus_t status = osMutexAcquire(worker->gate, timeout);
    if (status == osErrorResource || status == osErrorTimeout) return 1;
    if (status != osOK) { latch_fault(worker); return REJECT; }
    if (atomic_load_explicit(&worker->state, memory_order_acquire) == ACTIVE) return 0;
    if (osMutexRelease(worker->gate) != osOK) latch_fault(worker);
    return REJECT;
}
uint32_t manekey_mg24_rtos_reserve(void *context) { return reserve(context, 0); }
uint32_t manekey_mg24_rtos_reserve_wait(void *context) { return reserve(context, osWaitForever); }

uint32_t manekey_mg24_rtos_unreserve(void *context) {
    struct manekey_mg24_rtos_worker *worker = context;
    if (worker == NULL || osThreadGetId() == NULL || osMutexGetOwner(worker->gate) != osThreadGetId()
        || osMutexGetOwner(worker->lock) == osThreadGetId()) return REJECT;
    if (osMutexRelease(worker->gate) != osOK) { latch_fault(worker); return REJECT; }
    return atomic_load_explicit(&worker->state, memory_order_acquire) == ACTIVE ? 0 : REJECT;
}

int manekey_mg24_rtos_storage_enter(struct manekey_mg24_rtos_worker *worker, int *acquired) {
    if (acquired == NULL) return 0;
    *acquired = 0;
    if (worker == NULL || atomic_load_explicit(&worker->state, memory_order_acquire) != ACTIVE)
        return 0;
    osThreadId_t self = osThreadGetId();
    if (self == NULL) return 0;
    if (osMutexGetOwner(worker->lock) == self) return 1;
    /* A transient holder must not turn a bond read into a permanent error.
     * A finite wait also bounds a possible cycle through the SDK caller. */
    uint32_t timeout = 0;
    if (self == worker->thread) {
        uint32_t frequency = osKernelGetTickFreq();
        if (frequency == 0 || frequency > (UINT32_MAX - 999u) / 25u) return 0;
        timeout = (frequency * 25u + 999u) / 1000u;
    }
    osStatus_t status = osMutexAcquire(worker->lock, timeout);
    if (status != osOK) {
        if (status != osErrorResource && status != osErrorTimeout) latch_fault(worker);
        return 0;
    }
    *acquired = 1;
    if (atomic_load_explicit(&worker->state, memory_order_acquire) == ACTIVE) return 1;
    if (osMutexRelease(worker->lock) != osOK) latch_fault(worker);
    *acquired = 0;
    return 0;
}

int manekey_mg24_rtos_storage_leave(struct manekey_mg24_rtos_worker *worker, int acquired) {
    if (worker == NULL || (acquired != 0 && acquired != 1)) return 0;
    if (acquired && osMutexRelease(worker->lock) != osOK) {
        latch_fault(worker);
        return 0;
    }
    return atomic_load_explicit(&worker->state, memory_order_acquire) == ACTIVE;
}

int manekey_mg24_rtos_storage_bind(struct manekey_mg24_rtos_worker *worker) {
    if (worker == NULL || atomic_load_explicit(&worker->state, memory_order_acquire) != ACTIVE)
        return 0;
    struct manekey_mg24_rtos_worker *empty = NULL;
    return atomic_compare_exchange_strong_explicit(&storage_owner, &empty, worker,
        memory_order_release, memory_order_relaxed);
}

int manekey_mg24_rtos_storage_is_bound(void) {
    struct manekey_mg24_rtos_worker *worker = atomic_load_explicit(&storage_owner, memory_order_acquire);
    return worker != NULL && atomic_load_explicit(&worker->state, memory_order_acquire) == ACTIVE;
}

int manekey_mg24_rtos_storage_call(void (*call)(void *), void *context) {
#if defined(__arm__)
    uint32_t exception;
    __asm volatile("mrs %0, IPSR" : "=r"(exception));
    if (exception != 0) return 0;
#endif
    struct manekey_mg24_rtos_worker *worker = atomic_load_explicit(&storage_owner, memory_order_acquire);
    osThreadId_t self = osThreadGetId();
    if (worker == NULL || call == NULL || context == NULL || self == NULL || worker->thread == NULL
        || atomic_load_explicit(&worker->state, memory_order_acquire) != ACTIVE) return 0;
    if (self == worker->thread) { call(context); return 1; }
    unsigned idle = CALL_IDLE;
    if (!atomic_compare_exchange_strong_explicit(&worker->storage_call_state, &idle, CALL_CLAIMED,
            memory_order_acq_rel, memory_order_acquire)) return 0;
    worker->storage_call = call;
    worker->storage_call_context = context;
    atomic_store_explicit(&worker->storage_call_state, CALL_PENDING, memory_order_release);
    for (;;) {
        if (atomic_load_explicit(&worker->storage_call_state, memory_order_acquire) == CALL_DONE
            && atomic_load_explicit(&worker->state, memory_order_acquire) == ACTIVE) {
            worker->storage_call = NULL;
            worker->storage_call_context = NULL;
            atomic_store_explicit(&worker->storage_call_state, CALL_IDLE, memory_order_release);
            return 1;
        }
        /* Once published, even a scheduler/owner fault cannot release the
         * caller's stack: the worker might still hold its pointers. */
        if (osDelay(1) != osOK) {
            latch_fault(worker);
            for (;;) (void)osDelay(1);
        }
    }
}

int manekey_mg24_rtos_storage_scope_enter(int *acquired) {
    return manekey_mg24_rtos_storage_enter(
        atomic_load_explicit(&storage_owner, memory_order_acquire), acquired);
}

int manekey_mg24_rtos_storage_scope_leave(int acquired) {
    return manekey_mg24_rtos_storage_leave(
        atomic_load_explicit(&storage_owner, memory_order_acquire), acquired);
}

void manekey_mg24_rtos_storage_scope_fault(void) {
    manekey_mg24_rtos_fault(atomic_load_explicit(&storage_owner, memory_order_acquire));
}

_Noreturn void manekey_mg24_rtos_storage_scope_fail_stop(void) {
    manekey_mg24_rtos_storage_scope_fault();
    for (;;) (void)osDelay(1);
}

uint32_t manekey_mg24_rtos_deliver(struct manekey_mg24_rtos_worker *worker,
    void *table, const void *event, const uint8_t *payload, size_t length,
    const void *handles) {
    if (!manekey_mg24_rtos_enter(worker)) return REJECT;
    uint32_t result = manekey_mg24_ble_deliver(table, event, payload, length, handles);
    if (result > 1) latch_fault(worker);
    return manekey_mg24_rtos_leave(worker) ? result : REJECT;
}

uint32_t manekey_mg24_rtos_tick(struct manekey_mg24_rtos_worker *worker,
    void *table, uint8_t connection, uint16_t characteristic) {
    if (!manekey_mg24_rtos_enter(worker)) return REJECT;
    uint32_t result = manekey_mg24_ble_tick(table, connection, characteristic);
    if (result != 0) latch_fault(worker);
    return manekey_mg24_rtos_leave(worker) ? result : REJECT;
}

uint32_t manekey_mg24_rtos_uart_turn(struct manekey_mg24_rtos_worker *worker,
    void *table, uint64_t now) {
    if (!manekey_mg24_rtos_enter(worker)) return REJECT;
    uint32_t result = manekey_mg24_composite_turn(table, now);
    if (result != 0) latch_fault(worker);
    return manekey_mg24_rtos_leave(worker) ? result : REJECT;
}

static void worker_loop(void *arg) {
    struct manekey_mg24_rtos_worker *worker = arg;
    for (;;) {
        unsigned request = CALL_PENDING;
        if (atomic_load_explicit(&worker->state, memory_order_acquire) == ACTIVE
            && atomic_compare_exchange_strong_explicit(&worker->storage_call_state, &request, CALL_RUNNING,
                memory_order_acq_rel, memory_order_acquire)) {
            if (atomic_load_explicit(&worker->state, memory_order_acquire) == ACTIVE) {
                worker->storage_call(worker->storage_call_context);
                atomic_store_explicit(&worker->storage_call_state, CALL_DONE, memory_order_release);
            }
        }
        unsigned pending = INIT_PENDING;
        if (atomic_load_explicit(&worker->state, memory_order_acquire) == ACTIVE
            && atomic_compare_exchange_strong_explicit(&worker->init_state, &pending, INIT_RUNNING,
                memory_order_acq_rel, memory_order_acquire)) {
            uint32_t status = atomic_load_explicit(&worker->state, memory_order_acquire) == ACTIVE
                ? worker->init(worker->init_owner) : REJECT;
            if (status != 0) latch_fault(worker);
            atomic_store_explicit(&worker->init_state, status == 0 ? INIT_OK : INIT_FAILED,
                                  memory_order_release);
        }
        if (atomic_load_explicit(&worker->enabled, memory_order_acquire)) {
            uint32_t reservation = reserve(worker, 0);
            if (reservation == 0) {
                if (manekey_mg24_rtos_enter_reserved(worker)) {
                    uint32_t result = worker->turn(worker->owner);
                    if (result != 0) latch_fault(worker);
                    (void)manekey_mg24_rtos_leave_reserved(worker);
                }
                (void)manekey_mg24_rtos_unreserve(worker);
            } else if (reservation != 1) {
                latch_fault(worker);
            }
        }
        /* Faults retain the thread, task stack, owner and all borrowed state. */
        if (osDelay(worker->period_ticks) != osOK) latch_fault(worker);
    }
}

int manekey_mg24_rtos_initialize(struct manekey_mg24_rtos_worker *worker,
    uint32_t (*init)(void *), void *owner) {
    if (worker == NULL || init == NULL || owner == NULL || osThreadGetId() == NULL
        || worker->thread == NULL || osThreadGetId() == worker->thread
        || atomic_load_explicit(&storage_owner, memory_order_acquire) != worker
        || atomic_load_explicit(&worker->state, memory_order_acquire) != ACTIVE
        || atomic_load_explicit(&worker->enabled, memory_order_acquire))
        return 0;
    unsigned fresh = INIT_FRESH;
    if (!atomic_compare_exchange_strong_explicit(&worker->init_state, &fresh, INIT_CLAIMED,
            memory_order_acq_rel, memory_order_acquire)) return 0;
    uint32_t frequency = osKernelGetTickFreq();
    if (frequency == 0 || frequency > UINT32_MAX / 30u) { latch_fault(worker); return 0; }
    worker->init = init;
    worker->init_owner = owner;
    atomic_store_explicit(&worker->init_state, INIT_PENDING, memory_order_release);
    uint32_t start = osKernelGetTickCount();
    for (;;) {
        unsigned state = atomic_load_explicit(&worker->init_state, memory_order_acquire);
        if (state == INIT_OK)
            return atomic_load_explicit(&worker->state, memory_order_acquire) == ACTIVE;
        if (state == INIT_FAILED || atomic_load_explicit(&worker->state, memory_order_acquire) != ACTIVE
            || (uint32_t)(osKernelGetTickCount() - start) >= frequency * 30u
            || osDelay(1) != osOK) {
            latch_fault(worker);
            return 0;
        }
    }
}

int manekey_mg24_rtos_enable(struct manekey_mg24_rtos_worker *worker) {
    if (worker == NULL || atomic_load_explicit(&worker->state, memory_order_acquire) != ACTIVE
        || atomic_load_explicit(&worker->init_state, memory_order_acquire) != INIT_OK)
        return 0;
    bool expected = false;
    return atomic_compare_exchange_strong_explicit(&worker->enabled, &expected, true,
        memory_order_release, memory_order_relaxed);
}

uint32_t manekey_mg24_rtos_ready(struct manekey_mg24_rtos_worker *worker) {
    if (worker == NULL || atomic_load_explicit(&worker->state, memory_order_acquire) != ACTIVE)
        return REJECT;
    return atomic_load_explicit(&worker->enabled, memory_order_acquire) ? 1 : 0;
}

int manekey_mg24_rtos_start(struct manekey_mg24_rtos_worker *worker,
    manekey_mg24_worker_turn turn, void *owner, uint32_t period_ticks,
    const osMutexAttr_t *gate_attr, const osMutexAttr_t *mutex_attr, const osThreadAttr_t *thread_attr) {
    if (worker == NULL || turn == NULL || owner == NULL || period_ticks == 0
        || gate_attr == NULL || (gate_attr->attr_bits & osMutexPrioInherit) == 0
        || (gate_attr->attr_bits & osMutexRecursive) != 0
        || mutex_attr == NULL || (mutex_attr->attr_bits & osMutexPrioInherit) == 0
        || (mutex_attr->attr_bits & osMutexRecursive) != 0 || thread_attr == NULL
        || thread_attr->stack_mem == NULL || thread_attr->stack_size == 0)
        return 0;
    if (atomic_load_explicit(&worker->enabled, memory_order_relaxed)) return 0;
    unsigned expected = FRESH;
    if (!atomic_compare_exchange_strong_explicit(&worker->state, &expected, CLAIMED,
            memory_order_acq_rel, memory_order_acquire)) return 0;
    worker->turn = turn;
    worker->owner = owner;
    worker->period_ticks = period_ticks;
    if (!disjoint_mutex_storage(gate_attr, mutex_attr)) {
        latch_fault(worker);
        return 0;
    }
    worker->gate = osMutexNew(gate_attr);
    if (worker->gate == NULL) { latch_fault(worker); return 0; }
    worker->lock = osMutexNew(mutex_attr);
    if (worker->lock == NULL || worker->lock == worker->gate) {
        latch_fault(worker);
        return 0;
    }
    atomic_store_explicit(&worker->state, ACTIVE, memory_order_release);
    worker->thread = osThreadNew(worker_loop, worker, thread_attr);
    if (worker->thread == NULL) {
        latch_fault(worker);
        return 0;
    }
    return 1;
}
