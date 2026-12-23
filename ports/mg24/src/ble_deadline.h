#ifndef MANEKEY_MG24_BLE_DEADLINE_H
#define MANEKEY_MG24_BLE_DEADLINE_H
#include <stdint.h>

struct manekey_mg24_ble_deadline {
    uint64_t start, previous, duration;
    uint32_t progress_cycles;
};
/* A resumed radio needs uninterrupted airtime between complete storage scopes.
 * Advertising is configured at 100ms; allow a whole interval plus margin.
 * Connected polling uses 1ms. Neither value is an interoperability guarantee. */
struct manekey_mg24_ble_turn {
    uint64_t completed;
    uint32_t frequency;
};
static inline int manekey_mg24_ble_turn_ready_after(
    const struct manekey_mg24_ble_turn *turn, uint64_t ticks, uint32_t milliseconds) {
    if (turn->frequency == 0 || ticks < turn->completed) return 0;
    uint64_t delay = ((uint64_t)turn->frequency * milliseconds + 999u) / 1000u;
    return ticks - turn->completed >= delay;
}
static inline int manekey_mg24_ble_turn_ready(
    const struct manekey_mg24_ble_turn *turn, uint64_t ticks, int connected) {
    return manekey_mg24_ble_turn_ready_after(turn, ticks, connected ? 1u : 125u);
}
/* Caller samples after each SDK poll. This cannot interrupt a stuck SDK call. */
static inline int manekey_mg24_ble_deadline_start(
    struct manekey_mg24_ble_deadline *d, uint64_t ticks, uint32_t cycles, uint32_t frequency) {
    if (frequency == 0) return 0;
    *d = (struct manekey_mg24_ble_deadline){ticks, ticks, (uint64_t)frequency * 90u, cycles};
    return 1;
}
/* Candidate only: preserve regression/stall checks without a 90s expiry. */
static inline int manekey_mg24_ble_deadline_start_unbounded(
    struct manekey_mg24_ble_deadline *d, uint64_t ticks, uint32_t cycles, uint32_t frequency) {
    if (!manekey_mg24_ble_deadline_start(d, ticks, cycles, frequency)) return 0;
    d->duration = 0;
    return 1;
}
/* 0: continue, 1: normal expiry, 2: clock regression, 3: stalled tick source. */
static inline unsigned manekey_mg24_ble_deadline_poll(
    struct manekey_mg24_ble_deadline *d, uint64_t ticks, uint32_t cycles) {
    if (ticks < d->previous) return 2;
    if (ticks != d->previous) {
        d->previous = ticks;
        d->progress_cycles = cycles;
    } else if ((uint32_t)(cycles - d->progress_cycles) >= UINT32_C(0x40000000)) {
        return 3;
    }
    return d->duration != 0 && ticks - d->start >= d->duration ? 1 : 0;
}
#endif
