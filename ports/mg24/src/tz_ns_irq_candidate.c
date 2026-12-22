/* Offline hypothesis only: not linked into a deployable image. */
#ifndef MANEKEY_MG24_TZ_NS_IRQ_OFFLINE
#error "NS interrupt-mask candidate is offline only"
#endif
#include <stdint.h>

#if   defined(__ARM_FEATURE_CMSE) && (__ARM_FEATURE_CMSE & 1)
#define NS_ENTRY __attribute__((cmse_nonsecure_entry, used))
/* Serialize read/modify/write against Secure interrupts, restoring exactly
 * the prior Secure mask. Never modify Secure interrupt state permanently. */
static uint32_t mask_enter(void) {
    uint32_t secure, before, one = 1;
    __asm volatile("mrs %0, PRIMASK\n cpsid i\n mrs %1, PRIMASK_NS\n msr PRIMASK_NS, %2\n dsb\n isb\n msr PRIMASK, %0"
                   : "=&r"(secure), "=&r"(before) : "r"(one) : "memory");
    return before & 1u;
}
static void mask_leave(uint32_t before) {
    if (before == 0) {
        uint32_t secure, zero = 0;
        __asm volatile("mrs %0, PRIMASK\n cpsid i\n msr PRIMASK_NS, %1\n dsb\n isb\n msr PRIMASK, %0"
                       : "=&r"(secure) : "r"(zero) : "memory");
    }
}
static uint32_t mask_observe(void) {
    uint32_t before;
    __asm volatile("mrs %0, PRIMASK_NS" : "=r"(before) :: "memory");
    return before & 1u;
}
#else
#error "This source requires Secure CMSE"
#endif

/* An untrusted NS caller can mask NS interrupts indefinitely. These services
 * do not confer integrity on NS critical sections, protect against malicious
 * NS callers, or establish radio/DMA/Flash exclusion. A return value other
 * than 0 or 1 must never unmask interrupts. No current production boot binds
 * these entries, and their behavior on real hardware is unqualified. */
__attribute__((used)) volatile const uint32_t __ManeKeyTzNsIrqUnqualified = 1;
NS_ENTRY uint32_t manekey_mg24_tz_ns_irq_enter(void) {
    (void)__ManeKeyTzNsIrqUnqualified;
    return mask_enter();
}
NS_ENTRY void manekey_mg24_tz_ns_irq_exit(uint32_t before) {
    (void)__ManeKeyTzNsIrqUnqualified;
    mask_leave(before);
}
NS_ENTRY uint32_t manekey_mg24_tz_ns_irq_observe(void) { (void)__ManeKeyTzNsIrqUnqualified; return mask_observe(); }

/* Return a public cycle sample or an unambiguous error. Secure ownership of
 * the debug/clock registers and their uninterrupted progress remain unproven. */
NS_ENTRY uint64_t manekey_mg24_tz_ns_cycles(void) {
    (void)__ManeKeyTzNsIrqUnqualified;
    const volatile uint32_t *demcr = (const volatile uint32_t *)0xe000edfcu;
    const volatile uint32_t *ctrl = (const volatile uint32_t *)0xe0001000u;
    const volatile uint32_t *cycles = (const volatile uint32_t *)0xe0001004u;
    uint32_t status = *ctrl;
    if ((*demcr & (1u << 24)) == 0 || (status & 1u) == 0 ||
        (status & ((1u << 23) | (1u << 25))) != 0) return UINT64_MAX;
    return *cycles;
}
