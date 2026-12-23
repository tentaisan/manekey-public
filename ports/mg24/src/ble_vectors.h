#ifndef MANEKEY_MG24_BLE_VECTORS_H
#define MANEKEY_MG24_BLE_VECTORS_H
#include <stdint.h>
#include <stddef.h>
struct manekey_mg24_irq_binding { int32_t irq; void (*handler)(void); };
#ifdef MANEKEY_MG24_UART_IRQ_CANDIDATE
#define MANEKEY_MG24_IRQ_COUNT 18
#else
#define MANEKEY_MG24_IRQ_COUNT 17
#endif
extern const struct manekey_mg24_irq_binding mg24_radio_irq_refs[];
extern const size_t mg24_radio_irq_count;
/* Caller supplies disjoint valid storage. Validate all input before publishing.
 * This builds values only; it neither sets VTOR nor authorizes IRQ execution. */
int manekey_mg24_ble_vectors_build(uintptr_t *vectors, size_t capacity,
    const struct manekey_mg24_irq_binding *bindings, size_t count,
    uintptr_t stack, uintptr_t fault);
#ifdef MANEKEY_MG24_RTOS_CANDIDATE
/* The caller must provide the actual kernel handlers, all in executable RAM.
 * This does not establish the handlers' transitive RAM closure. */
int manekey_mg24_rtos_vectors_build(uintptr_t *vectors, size_t capacity,
    const struct manekey_mg24_irq_binding *bindings, size_t count,
    uintptr_t stack, uintptr_t fault, uintptr_t pendsv, uintptr_t svc, uintptr_t systick);
#endif
/* Requires masked Thread, disabled external IRQ/SysTick, Secure IRQ
 * routing. Installs vectors only; caller still owns access/priority/startup. */
int manekey_mg24_ble_vectors_install(void);
int manekey_mg24_ble_vectors_ready(void);
/* Read-only check of priorities established by the pinned SDK, not an IRQ
 * installer. Call after stack initialization, before accepting runtime events. */
int manekey_mg24_ble_priorities_valid(void);
#endif
