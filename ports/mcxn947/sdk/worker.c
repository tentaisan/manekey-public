#include "fsl_common.h"
#include "worker_signals.h"

extern void manekey_usb_worker_turn(void);
#ifdef MANEKEY_NONSECURE_USB
void USB_DeviceClockInit(void) {}

/* Entered through BLXNS in Thread mode. Return after one bounded turn. */
void manekey_nonsecure_entry(void)
{
    manekey_usb_worker_turn();
}

/* Fixed entry table consumed by the Secure startup. Its data and BSS
 * ranges come from the same SDK linker script as the RAM image. */
extern uint32_t __StackTop, __StackLimit, __etext, __data_start__, __data_end__;
extern uint32_t __bss_start__, __bss_end__, __Vectors;
__attribute__((used, section(".manekey_ns_image")))
const uintptr_t manekey_ns_image[] = {
    (uintptr_t)&__Vectors, (uintptr_t)&__StackTop, (uintptr_t)&__StackLimit,
    (uintptr_t)&__etext, (uintptr_t)&__data_start__, (uintptr_t)&__data_end__,
    (uintptr_t)&__bss_start__, (uintptr_t)&__bss_end__, (uintptr_t)manekey_nonsecure_entry,
};
#else
static void manekey_usb_worker_wait(void);
static void manekey_usb_worker_done(void);
#endif

_Noreturn void manekey_usb_worker_fail(void)
{
    __disable_irq();
    for (;;) __WFI();
}

#ifndef MANEKEY_NONSECURE_USB
int main(void)
{
    atomic_store_explicit(&WORKER_SIGNALS->ready, 1, memory_order_release);
    for (;;) {
        manekey_usb_worker_wait();
        manekey_usb_worker_turn();
        manekey_usb_worker_done();
    }
}
#else
int main(void) { manekey_usb_worker_fail(); }
#endif

#ifndef MANEKEY_NONSECURE_USB
static void manekey_usb_worker_wait(void)
{
    while (!atomic_exchange_explicit(&WORKER_SIGNALS->request, 0, memory_order_acquire)) {
        __WFE();
    }
}
static void manekey_usb_worker_done(void)
{
    atomic_store_explicit(&WORKER_SIGNALS->response, 1, memory_order_release);
}
#endif
