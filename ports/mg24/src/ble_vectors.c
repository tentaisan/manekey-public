#include "ble_vectors.h"
static int ram_handler(uintptr_t address) {
    uintptr_t code = address & ~(uintptr_t)1;
#ifdef MANEKEY_MG24_TZ_LAYOUT_CANDIDATE
    return (address & 1) != 0 && code >= 0x20000008u && code < 0x20002000u;
#else
    return (address & 1) != 0 && ((code >= 0x20000008u && code < 0x2001f000u)
        || (code >= 0x20024000u && code < 0x20038000u));
#endif
}
int manekey_mg24_ble_vectors_build(uintptr_t *vectors, size_t capacity,
    const struct manekey_mg24_irq_binding *bindings, size_t count,
    uintptr_t stack, uintptr_t fault) {
#ifdef MANEKEY_MG24_TZ_LAYOUT_CANDIDATE
    const int valid_stack = stack == 0x20014000u;
#elif defined(MANEKEY_MG24_COMPOSITE_TURN)
    const int valid_stack = stack == 0x2001f000u || stack == 0x2003f000u;
#else
    const int valid_stack = stack == 0x2003f000u;
#endif
    if (vectors == NULL || bindings == NULL || capacity != 128 || count == 0 || count > MANEKEY_MG24_IRQ_COUNT
        || !valid_stack || !ram_handler(fault)) return 0;
    for (size_t i = 0; i < count; ++i) {
        if ((bindings[i].irq < 0 && bindings[i].irq != -2) || bindings[i].irq > 111
            || !ram_handler((uintptr_t)bindings[i].handler)) return 0;
        for (size_t j = 0; j < i; ++j) if (bindings[i].irq == bindings[j].irq) return 0;
    }
    for (size_t i = 0; i < capacity; ++i) vectors[i] = fault;
    vectors[0] = stack;
    for (size_t i = 0; i < count; ++i) vectors[bindings[i].irq + 16] = (uintptr_t)bindings[i].handler;
    return 1;
}
#ifdef MANEKEY_MG24_RTOS_CANDIDATE
int manekey_mg24_rtos_vectors_build(uintptr_t *vectors, size_t capacity,
    const struct manekey_mg24_irq_binding *bindings, size_t count,
    uintptr_t stack, uintptr_t fault, uintptr_t pendsv, uintptr_t svc, uintptr_t systick) {
    if (!ram_handler(pendsv) || !ram_handler(svc) || !ram_handler(systick)
        || bindings == NULL || count == 0 || count > MANEKEY_MG24_IRQ_COUNT) return 0;
    size_t found = 0;
    for (size_t i = 0; i < count; ++i) {
        if (bindings[i].irq == -2) {
            if ((uintptr_t)bindings[i].handler != pendsv) return 0;
            ++found;
        }
    }
    if (found != 1 || !manekey_mg24_ble_vectors_build(vectors, capacity,
            bindings, count, stack, fault)) return 0;
    vectors[11] = svc;
    vectors[15] = systick;
    return 1;
}
#endif
