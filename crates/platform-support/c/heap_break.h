#ifndef MANEKEY_HEAP_BREAK_H
#define MANEKEY_HEAP_BREAK_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Arithmetic only. The composing port owns a disjoint memory region and serializes
 * all calls. Initializing an owner with live allocations is forbidden. */
struct manekey_heap_break { uintptr_t base, limit, current, alignment; };

static inline bool manekey_heap_break_init(struct manekey_heap_break *heap,
                                         uintptr_t base, uintptr_t limit, uintptr_t alignment) {
  if (heap == NULL || alignment == 0 || (alignment & (alignment-1)) != 0
      || base == 0 || base % alignment != 0 || base >= limit || limit == UINTPTR_MAX) { return false; }
  *heap = (struct manekey_heap_break){base, limit, base, alignment};
  return true;
}

static inline bool manekey_heap_break_adjust(struct manekey_heap_break *heap,
                                           intptr_t increment, uintptr_t *previous) {
  if (heap == NULL || previous == NULL || heap->alignment == 0
      || (heap->alignment & (heap->alignment-1)) != 0
      || heap->base == 0 || heap->base % heap->alignment != 0
      || heap->base >= heap->limit || heap->limit == UINTPTR_MAX
      || heap->current < heap->base || heap->current > heap->limit) { return false; }
  uintptr_t next;
  if (increment < 0) {
    /* Unsigned subtraction also handles INTPTR_MIN without signed negation. */
    uintptr_t magnitude = 0 - (uintptr_t)increment;
    if (magnitude > heap->current - heap->base) { return false; }
    next = heap->current - magnitude;
  } else {
    uintptr_t magnitude = (uintptr_t)increment;
    if (magnitude > heap->limit - heap->current) { return false; }
    next = heap->current + magnitude;
  }
  *previous = heap->current;
  heap->current = next;
  return true;
}
#endif
