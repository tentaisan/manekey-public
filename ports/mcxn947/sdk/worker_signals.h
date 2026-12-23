#ifndef MANEKEY_WORKER_SIGNALS_H
#define MANEKEY_WORKER_SIGNALS_H

#include <stdint.h>
#include <stdatomic.h>

/* The Rust packet mailbox uses the first 1 KiB. These flags use the next
 * words in the CPU0 linker reserve, outside both SDK BSS regions. */
typedef struct {
    _Atomic uint32_t request;
    _Atomic uint32_t response;
    _Atomic uint32_t ready;
} WorkerSignals;

#define WORKER_SIGNALS ((WorkerSignals *)(uintptr_t)0x2004c400u)

#endif
