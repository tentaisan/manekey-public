#include <stdbool.h>
#include "fsl_common.h"
#include "FreeRTOS.h"
#include "task.h"

extern void manekey_run(void);
extern void manekey_usb_worker_turn(void);
static void manekey_usb_worker_wait(void);
static void manekey_usb_worker_done(void);
extern void manekey_up_led(bool waiting);

static StackType_t owner_stack[168 * 1024 / sizeof(StackType_t)];
static StackType_t usb_stack[4 * 1024 / sizeof(StackType_t)];
static StackType_t idle_stack[configMINIMAL_STACK_SIZE];
static StackType_t timer_stack[configTIMER_TASK_STACK_DEPTH];
static StaticTask_t owner_tcb, usb_tcb, idle_tcb, timer_tcb;
static TaskHandle_t owner_task, usb_task;

_Noreturn void manekey_usb_worker_fail(void)
{
    __disable_irq();
    manekey_up_led(false);
    for (;;) __WFI();
}

void vApplicationGetIdleTaskMemory(StaticTask_t **tcb, StackType_t **stack,
                                   configSTACK_DEPTH_TYPE *depth)
{
    *tcb = &idle_tcb;
    *stack = idle_stack;
    *depth = ARRAY_SIZE(idle_stack);
}

/* The SDK's FreeRTOS OSA enables timer support for event groups. */
void vApplicationGetTimerTaskMemory(StaticTask_t **tcb, StackType_t **stack,
                                    configSTACK_DEPTH_TYPE *depth)
{
    *tcb = &timer_tcb;
    *stack = timer_stack;
    *depth = ARRAY_SIZE(timer_stack);
}

void vApplicationStackOverflowHook(TaskHandle_t task, char *name)
{
    (void)task;
    (void)name;
    manekey_usb_worker_fail();
}

static void run_owner(void *argument)
{
    (void)argument;
    manekey_run();
    manekey_usb_worker_fail();
}

static void run_usb(void *argument)
{
    (void)argument;
    for (;;) {
        manekey_usb_worker_wait();
        manekey_usb_worker_turn();
        manekey_usb_worker_done();
    }
}

void manekey_start_tasks(void)
{
    usb_task = xTaskCreateStatic(run_usb, "USB", ARRAY_SIZE(usb_stack), NULL,
                                tskIDLE_PRIORITY + 2, usb_stack, &usb_tcb);
    owner_task = xTaskCreateStatic(run_owner, "3AP", ARRAY_SIZE(owner_stack), NULL,
                                  tskIDLE_PRIORITY + 1, owner_stack, &owner_tcb);
    if (usb_task && owner_task) vTaskStartScheduler();
    manekey_usb_worker_fail();
}

bool manekey_usb_worker_request(void)
{
    xTaskNotifyGive(usb_task);
    return ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(100)) == 1;
}

static void manekey_usb_worker_wait(void)
{
    if (ulTaskNotifyTake(pdTRUE, portMAX_DELAY) != 1) manekey_usb_worker_fail();
}

static void manekey_usb_worker_done(void)
{
    xTaskNotifyGive(owner_task);
}

void manekey_usb_worker_idle(void)
{
    vTaskDelay(1);
}
