#include <stdbool.h>
#include <string.h>
#include "fsl_common.h"
#include "fsl_cache_lpcac.h"
#include "worker_signals.h"

extern const uint8_t manekey_cpu1_image_start[], manekey_cpu1_image_end[];
extern uint64_t manekey_now_ms(void);
extern void manekey_usb_worker_initialize(void);
extern void manekey_up_led(bool waiting);

enum { CORE1_RAM = 0x2004e000u, CORE1_IMAGE_LIMIT = 104 * 1024u };

static bool wait_for(_Atomic uint32_t *flag)
{
    const uint64_t start = manekey_now_ms();
    while (!atomic_load_explicit(flag, memory_order_acquire)) {
        if (manekey_now_ms() - start >= 100) return false;
        __NOP();
    }
    return true;
}

bool manekey_start_cpu1(void)
{
    /* MCUX MCMGR's MCX Nx4x CPU1 reset/clock key sequence. SRAM execution
     * keeps the USB worker out of Flash while CPU0 programs Bank 1. */
    const uint32_t control = SYSCON->CPUCTRL | 0xc0c48000u;
    SYSCON->CPUCTRL = control | SYSCON_CPUCTRL_CPU1RSTEN_MASK;
    __DSB();
    manekey_usb_worker_initialize();
    atomic_init(&WORKER_SIGNALS->request, 0);
    atomic_init(&WORKER_SIGNALS->response, 0);
    atomic_init(&WORKER_SIGNALS->ready, 0);
    const uintptr_t length = (uintptr_t)manekey_cpu1_image_end - (uintptr_t)manekey_cpu1_image_start;
    if (length < 8 || length > CORE1_IMAGE_LIMIT) return false;
    memcpy((void *)(uintptr_t)CORE1_RAM, manekey_cpu1_image_start, length);
    L1CACHE_InvalidateCodeCache();
    SYSCON->CPBOOT = CORE1_RAM;
    SYSCON->CPUCTRL = control | SYSCON_CPUCTRL_CPU1RSTEN_MASK | SYSCON_CPUCTRL_CPU1CLKEN_MASK;
    __DSB();
    SYSCON->CPUCTRL = (control | SYSCON_CPUCTRL_CPU1CLKEN_MASK) & ~SYSCON_CPUCTRL_CPU1RSTEN_MASK;
    __DSB();
    return wait_for(&WORKER_SIGNALS->ready);
}

bool manekey_usb_worker_request(void)
{
    atomic_store_explicit(&WORKER_SIGNALS->response, 0, memory_order_relaxed);
    atomic_store_explicit(&WORKER_SIGNALS->request, 1, memory_order_release);
    __SEV();
    return wait_for(&WORKER_SIGNALS->response);
}

void manekey_usb_worker_idle(void)
{
    __WFI();
}

_Noreturn void manekey_usb_worker_fail(void)
{
    SYSCON->CPUCTRL = (SYSCON->CPUCTRL | 0xc0c48000u | SYSCON_CPUCTRL_CPU1RSTEN_MASK) &
                      ~SYSCON_CPUCTRL_CPU1CLKEN_MASK;
    __disable_irq();
    manekey_up_led(false);
    for (;;) __WFI();
}
