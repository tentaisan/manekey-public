#include "heap_break.h"
#include "em_core.h"
#include <errno.h>

/* These symbols must delimit a dedicated linker-owned region. Do not alias the
 * Rust allocator, static data, stack, DMA buffers or a second SDK heap. */
extern unsigned char __ManeKeyCHeapBase[];
extern unsigned char __ManeKeyCHeapLimit[];
static struct manekey_heap_break heap;

void *_sbrk(int increment) {
  CORE_DECLARE_IRQ_STATE;
  CORE_ENTER_CRITICAL();
  bool ready = heap.base != 0 || manekey_heap_break_init(
      &heap, (uintptr_t)__ManeKeyCHeapBase, (uintptr_t)__ManeKeyCHeapLimit, _Alignof(max_align_t));
  uintptr_t previous = 0;
  bool success = ready && manekey_heap_break_adjust(&heap, (intptr_t)increment, &previous);
  if (!success) { errno = ENOMEM; }
  CORE_EXIT_CRITICAL();
  return success ? (void *)previous : (void *)(uintptr_t)UINTPTR_MAX;
}
