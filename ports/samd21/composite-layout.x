ASSERT(ORIGIN(FLASH) + LENGTH(FLASH) == 0x3A000, "3AP media reservation changed");
ASSERT(_stack_start - _stack_end >= 0x2000, "3AP needs at least 8 KiB reserved for stack");
