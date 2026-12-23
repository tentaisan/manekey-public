/* Link-only experiment, not a qualified SDK critical-section implementation. */
#ifndef MANEKEY_MG24_TZ_NS_IRQ_OFFLINE
#error "NS interrupt-mask candidate is offline only"
#endif
#include <stdint.h>

extern uint32_t manekey_mg24_tz_ns_irq_enter(void);
extern void manekey_mg24_tz_ns_irq_exit(uint32_t before);
extern uint32_t manekey_mg24_tz_ns_irq_observe(void);
__attribute__((used)) volatile const uint32_t __ManeKeyTzNsCoreUnqualified = 1;

/* Strong definitions intentionally replace the fixed SDK's weak functions.
 * Gateway availability, reentry, IRQ priorities and secure interrupt behavior
 * remain caller obligations. No current product build links this file. */
uint32_t CORE_EnterCritical(void) { (void)__ManeKeyTzNsCoreUnqualified; return manekey_mg24_tz_ns_irq_enter(); }
void CORE_ExitCritical(uint32_t before) { (void)__ManeKeyTzNsCoreUnqualified; manekey_mg24_tz_ns_irq_exit(before); }
uint32_t CORE_EnterAtomic(void) { (void)__ManeKeyTzNsCoreUnqualified; return manekey_mg24_tz_ns_irq_enter(); }
void CORE_ExitAtomic(uint32_t before) { (void)__ManeKeyTzNsCoreUnqualified; manekey_mg24_tz_ns_irq_exit(before); }
int manekey_mg24_tz_ns_irq_unmasked(void) { (void)__ManeKeyTzNsCoreUnqualified; return manekey_mg24_tz_ns_irq_observe() == 0; }
