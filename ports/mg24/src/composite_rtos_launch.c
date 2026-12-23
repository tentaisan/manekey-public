#ifndef MANEKEY_MG24_RTOS_CANDIDATE
#error "MG24 RTOS launch is an unqualified offline candidate"
#endif
#include "em_device.h"
#include "FreeRTOS.h"
#include "task.h"
#include "sl_sleeptimer.h"
#include "ble_board_startup.h"
#include "ble_resources.h"
#include "ble_vectors.h"
#include "composite_rtos_schedule.h"

#if configCHECK_FOR_STACK_OVERFLOW < 2
#error "MG24 RTOS candidate requires FreeRTOS stack overflow checking"
#endif
#if configUSE_PREEMPTION != 1
#error "MG24 RTOS candidate requires a preemptive scheduler"
#endif

extern uint32_t manekey_mg24_ble_dma_fence_ready(void);
extern uint32_t manekey_mg24_ble_ui_start(void);
extern uint32_t manekey_mg24_composite_start(void);
extern uint32_t manekey_mg24_task_crypto_init(void *);
extern void manekey_mg24_task_entry(void);
extern sl_status_t manekey_mg24_ble_register_profile(struct manekey_mg24_gatt_handles *);
extern sl_status_t manekey_mg24_ble_advertising(uint8_t *, size_t *, uint8_t *, size_t *);
extern void sl_rail_util_pa_init(void);

/* Sizing is an offline hypothesis, not measured high-water or a product limit. */
static uint64_t frontend_stack[8192] __attribute__((section(".rtos_stacks"), aligned(8)));
static uint64_t worker_stack[4096] __attribute__((section(".rtos_stacks"), aligned(8)));
static StaticTask_t frontend_control, worker_control;
static struct manekey_mg24_rtos_worker worker;
static struct manekey_mg24_ble_runtime runtime = {
    .register_gatt = manekey_mg24_ble_register_profile,
    .advertising_data = manekey_mg24_ble_advertising,
};
static struct manekey_mg24_rtos_ble ble = {.runtime = &runtime};
static struct manekey_mg24_rtos_sender sender;
static const osMutexAttr_t gate_attr = {.attr_bits = osMutexPrioInherit};
static const osMutexAttr_t mutex_attr = {.attr_bits = osMutexPrioInherit};
static const osThreadAttr_t worker_attr = {
    .name = "mg24-owner", .cb_mem = &worker_control, .cb_size = sizeof(worker_control),
    .stack_mem = worker_stack, .stack_size = sizeof(worker_stack), .priority = osPriorityNormal,
};
static const osThreadAttr_t frontend_attr = {
    .name = "mg24-frontend", .cb_mem = &frontend_control, .cb_size = sizeof(frontend_control),
    .stack_mem = frontend_stack, .stack_size = sizeof(frontend_stack), .priority = osPriorityNormal,
};
static uint64_t clock_ticks(void *owner) {
    (void)owner;
    return sl_sleeptimer_get_tick_count64();
}
static struct manekey_mg24_rtos_schedule schedule = {
    .worker = &worker, .ble = &ble, .sender = &sender,
    .gate_attr = &gate_attr, .mutex_attr = &mutex_attr, .thread_attr = &worker_attr,
    .worker_ticks = 1, .loop_ticks = 1, .clock = clock_ticks, .clock_owner = &worker,
    .crypto_init = manekey_mg24_task_crypto_init, .crypto_owner = &worker,
};

static _Noreturn void stop(void) { __disable_irq(); for (;;) __NOP(); }

/* A damaged task stack must not resume through the SDK's weak empty hook. */
__attribute__((naked, noreturn)) void vApplicationStackOverflowHook(
    TaskHandle_t task __attribute__((unused)), char *name __attribute__((unused))) {
    __asm volatile("cpsid i\n1: nop\nb 1b");
}

static void frontend(void *unused) { (void)unused; manekey_mg24_task_entry(); stop(); }

/* Call once from masked cold boot; retain all state on every failure. */
_Noreturn void manekey_mg24_rtos_launch(void) {
    enum manekey_mg24_board_stage stage = MG24_BOARD_COLD;
    if (__get_IPSR() != 0 || __get_PRIMASK() != 1 || __get_CONTROL() != 0
        || !manekey_mg24_ble_vectors_ready() || !manekey_mg24_ble_dma_fence_ready()
        || !manekey_mg24_ble_resources_install()) stop();
    CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
    if ((DWT->CTRL & DWT_CTRL_NOCYCCNT_Msk) != 0) stop();
    DWT->CYCCNT = 0;
    DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
    __DSB(); __ISB();
    if ((DWT->CTRL & DWT_CTRL_CYCCNTENA_Msk) == 0) stop();
    if (manekey_mg24_setup_clock_start(&stage) != SL_STATUS_OK
        || sl_sleeptimer_init() != SL_STATUS_OK || manekey_mg24_ble_ui_start() != 0
        || manekey_mg24_composite_start() != 0) stop();
    sl_rail_util_pa_init();
    if (!manekey_mg24_rtos_schedule_bind(&schedule) || osKernelInitialize() != osOK
        || osThreadNew(frontend, NULL, &frontend_attr) == NULL) stop();
    (void)osKernelStart();
    stop();
}
