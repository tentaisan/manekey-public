/* Candidate only for the 128 KiB geometry. Preserve all three stores across app changes. */
MEMORY {
  FLASH : ORIGIN = 0x08000000, LENGTH = 108K
  RAM   : ORIGIN = 0x20000000, LENGTH = 20K
}
ASSERT(ORIGIN(FLASH) + LENGTH(FLASH) == 0x0801B000, "3AP media must begin immediately after the app");
ASSERT(_stack_start - _stack_end >= 8K, "3AP needs at least 8 KiB of stack");
