/* Fail closed if a dependency's broader memory.x is selected instead. */
ASSERT(__ch32v305_app_bytes == 112K || __ch32v305_app_bytes == 120K,
       "CH32V305 expects a qualified app layout");
ASSERT(ORIGIN(FLASH) == 0 && LENGTH(FLASH) == __ch32v305_app_bytes,
       "CH32V305 app overlaps reserved media");
ASSERT(ORIGIN(USR) == 0x08000000 && LENGTH(USR) == __ch32v305_app_bytes,
       "CH32V305 USR must exclude media and unqualified additional views");
ASSERT(ORIGIN(RAM) == 0x20000000 && LENGTH(RAM) == 32K,
       "CH32V305 SRAM must be 32 KiB");
ASSERT(DEFINED(__ch32v305_split) ?
       (__ch32v305_app_bytes == 112K && ORIGIN(EXT) == 0x20000 && LENGTH(EXT) == 96K
        && ADDR(.exttext) >= ORIGIN(EXT)
        && LOADADDR(.data) >= ORIGIN(EXT)
        && LOADADDR(.data) + SIZEOF(.data) <= ORIGIN(EXT) + LENGTH(EXT))
       : LOADADDR(.data) + SIZEOF(.data) <= __ch32v305_app_bytes,
       "CH32V305 data LOAD exceeds app Flash");
ASSERT(ADDR(.uninit) + SIZEOF(.uninit) + _heap_size
       + (_max_hart_id + 1) * _hart_stack_size <= _stack_start,
       "CH32V305 static RAM overlaps reserved heap/stack");
