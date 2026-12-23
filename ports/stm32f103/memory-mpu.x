/* The top 4 KiB of SRAM is mapped separately for the unprivileged thread.
 * Explicitly override the cortex-m-rt stack top; this script is added after link.x.
 */
_stack_start = 0x20004000;
ASSERT(_stack_start - _stack_end >= 12K, "MPU FIDO needs at least 12 KiB of privileged stack");
ASSERT(__ebss <= _stack_start && __edata <= _stack_start, "MPU user window overlaps privileged data");
ASSERT(LOADADDR(.data) + SIZEOF(.data) <= 0x0800e000, "MPU FIDO must fit within executable user Flash");
