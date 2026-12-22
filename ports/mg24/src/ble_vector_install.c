#include "em_device.h"
#include "ble_vectors.h"
#include "em_core.h"
#ifdef MANEKEY_MG24_RTOS_CANDIDATE
#ifndef MANEKEY_MG24_COMPOSITE_TURN
#error "RTOS vectors require the composite stack layout"
#endif
#include "FreeRTOS.h"
_Static_assert(configMAX_SYSCALL_INTERRUPT_PRIORITY == 0x30,
               "RTOS radio priority requires audited syscall threshold");
/* CMSIS-RTOS2 supplies a wrapper around the renamed FreeRTOS tick handler. */
#undef SysTick_Handler
extern void PendSV_Handler(void);
extern void SVC_Handler(void);
extern void SysTick_Handler(void);
#endif
_Static_assert(__NVIC_PRIO_BITS == 4 && CORE_ATOMIC_BASE_PRIORITY_LEVEL == 3,
               "Audited SDK IRQ priorities changed");
static uintptr_t vectors[128] __attribute__((aligned(512)));
static int installed;
#ifdef MANEKEY_MG24_COMPOSITE_TURN
extern unsigned char __ManeKeyInitialStack[];
#endif
static void fault(void) {
    __disable_irq();
#ifdef MANEKEY_MG24_TZ_LAYOUT_CANDIDATE
    volatile uint32_t *markers = (volatile uint32_t *)0x20014000u;
#else
    volatile uint32_t *markers = (volatile uint32_t *)0x2001f000u;
#endif
    markers[0] = 0x4d47ef01;
    markers[1] = __get_IPSR();
    markers[2] = SCB->CFSR;
    for (;;) __NOP(); // Preserve stack/DMA until independent quiescence proof.
}
int manekey_mg24_ble_vectors_install(void) {
    if (installed || __get_IPSR() != 0 || __get_PRIMASK() != 1
        || __get_CONTROL() != 0 || __get_BASEPRI() != 0 || __get_FAULTMASK() != 0
        || NVIC_GetPriorityGrouping() != 0
        || mg24_radio_irq_count != MANEKEY_MG24_IRQ_COUNT || (SysTick->CTRL & SysTick_CTRL_ENABLE_Msk) != 0) return 0;
    for (unsigned i = 0; i < 4; ++i) {
        if (NVIC->ISER[i] != 0 || NVIC->ITNS[i] != 0) return 0;
    }
#ifdef MANEKEY_MG24_RTOS_CANDIDATE
    /* The pinned stack skips irq_init when its RTOS flag is set. Match its
     * non-RTOS radio priorities without changing PendSV/SysTick ownership. */
    for (int irq = 31; irq <= 37; ++irq) {
        NVIC_SetPriority((IRQn_Type)irq, 4);
        if (NVIC_GetPriority((IRQn_Type)irq) != 4) return 0;
    }
    if (!manekey_mg24_rtos_vectors_build(vectors, 128, mg24_radio_irq_refs,
            mg24_radio_irq_count, (uintptr_t)__ManeKeyInitialStack, (uintptr_t)fault,
            (uintptr_t)PendSV_Handler, (uintptr_t)SVC_Handler, (uintptr_t)SysTick_Handler)) return 0;
#else
    if (!manekey_mg24_ble_vectors_build(vectors, 128, mg24_radio_irq_refs,
#ifdef MANEKEY_MG24_COMPOSITE_TURN
            mg24_radio_irq_count, (uintptr_t)__ManeKeyInitialStack, (uintptr_t)fault)) return 0;
#else
            mg24_radio_irq_count, 0x2003f000u, (uintptr_t)fault)) return 0;
#endif
#endif
    SCB->VTOR = (uint32_t)vectors;
    __DSB(); __ISB();
    if (SCB->VTOR != (uint32_t)vectors) return 0;
    installed = 1;
    return 1;
}
int manekey_mg24_ble_vectors_ready(void) {
#if defined(MANEKEY_MG24_TZ_NS_SECURE_CLOCK_OWNER)
#if !defined(MANEKEY_MG24_TZ_LAYOUT_CANDIDATE) || !defined(MANEKEY_MG24_TZ_NS_SECURE_EM4_OWNER)
#error "relocated NS flash vectors are an offline TrustZone candidate only"
#endif
    __asm__(".global __ManeKeyTzSplitClockUnqualified\n.equ __ManeKeyTzSplitClockUnqualified, 1");
    /* Offline relocated NS uses the locked flash vector table validated by
     * Secure handoff, not the legacy RAM table. VTOR alone cannot prove the
     * table, lock, attribution or image provenance. */
    return SCB->VTOR == 0x0809a000u;
#else
    return installed && SCB->VTOR == (uint32_t)vectors;
#endif
}
int manekey_mg24_ble_priorities_valid(void) {
    if (!manekey_mg24_ble_vectors_ready() || NVIC_GetPriorityGrouping() != 0
        || NVIC_GetPriority(HFXO0_IRQn) != CORE_ATOMIC_BASE_PRIORITY_LEVEL - 1
#ifdef MANEKEY_MG24_RTOS_CANDIDATE
        || NVIC_GetPriority(PendSV_IRQn) != (configKERNEL_INTERRUPT_PRIORITY >> (8 - __NVIC_PRIO_BITS))
        || NVIC_GetPriority(SysTick_IRQn) != (configKERNEL_INTERRUPT_PRIORITY >> (8 - __NVIC_PRIO_BITS))) return 0;
#else
        || NVIC_GetPriority(PendSV_IRQn) != 5) return 0;
#endif
#if !defined(MANEKEY_MG24_TZ_NS_SECURE_CLOCK_OWNER)
    for (unsigned i = 0; i < 4; ++i) if (NVIC->ITNS[i] != 0) return 0;
#endif
    /* These seven bytes match pinned irq_init; the RTOS path sets them above.
     * Other RAIL IRQ priorities remain RAIL-owned, not guessed here. */
    for (int irq = 31; irq <= 37; ++irq) {
        if (NVIC_GetPriority((IRQn_Type)irq) != 4) return 0;
    }
    return 1;
}
