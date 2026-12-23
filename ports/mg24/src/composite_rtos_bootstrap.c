#ifndef MANEKEY_MG24_RTOS_CANDIDATE
#error "MG24 RTOS bootstrap is an unqualified candidate"
#endif
#include "composite_rtos_bootstrap.h"
#include "em_device.h"
#define BOOT_IPSR() __get_IPSR()
#define BOOT_CONTROL() __get_CONTROL()
#include "sl_bt_rtos_adaptation.h"

enum { REJECT = 0x21 };
uint32_t manekey_mg24_rtos_bootstrap(struct manekey_mg24_rtos_worker *worker,
    struct manekey_mg24_rtos_ble *ble, void *table, manekey_mg24_worker_turn turn,
    void *owner, uint32_t period_ticks, const osMutexAttr_t *gate_attr,
    const osMutexAttr_t *mutex_attr, const osThreadAttr_t *thread_attr,
    uint32_t (*crypto_init)(void *), void *crypto_owner) {
    if (worker == NULL || ble == NULL || ble->runtime == NULL || ble->worker != NULL
        || ble->table != NULL || table == NULL || crypto_init == NULL || crypto_owner == NULL
        || BOOT_IPSR() != 0 || (BOOT_CONTROL() & 3u) != 2u
        || osKernelGetState() != osKernelRunning || osThreadGetId() == NULL) return REJECT;
    if (!manekey_mg24_rtos_start(worker, turn, owner, period_ticks, gate_attr, mutex_attr, thread_attr))
        return REJECT;
    ble->worker = worker;
    ble->table = table;
    if (!manekey_mg24_rtos_storage_bind(worker)
        || !manekey_mg24_rtos_initialize(worker, crypto_init, crypto_owner)
        || manekey_mg24_ble_rtos_prepare(ble->runtime) != SL_STATUS_OK
        || !manekey_mg24_rtos_ble_bind(ble)) {
        manekey_mg24_rtos_fault(worker);
        return REJECT;
    }
    /* No BGAPI operation may occur before this point. */
    sli_bt_rtos_adaptation_kernel_start();
    if (sl_bt_rtos_init() != SL_STATUS_OK || !manekey_mg24_rtos_ble_sdk_started(ble)) {
        manekey_mg24_rtos_fault(worker);
        return REJECT;
    }
    return 0;
}
