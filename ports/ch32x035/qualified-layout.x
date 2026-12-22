ASSERT(ORIGIN(FLASH) == 0 && LENGTH(FLASH) ==
       (DEFINED(__manekey_small_card_media) ? 57K :
        DEFINED(__manekey_card_media) ? 53K :
        (DEFINED(__manekey_media_1k) ? 61K : (DEFINED(__manekey_media_2k) ? 60K :
         (DEFINED(__manekey_media_4k) ? 58K : 54K)))),
       "CH32X035 app must exclude reserved media");
ASSERT(!DEFINED(__manekey_card_media) || ORIGIN(USR) + LENGTH(USR) == 0x0800D400,
       "CH32X035 card app must stop before PIV, OpenPGP and FIDO media");
ASSERT(!DEFINED(__manekey_small_card_media) || ORIGIN(USR) + LENGTH(USR) == 0x0800E400,
       "CH32X035 small card app must stop before PIV, OpenPGP and FIDO media");
ASSERT(ORIGIN(USR) == 0x08000000 && LENGTH(USR) == LENGTH(FLASH),
       "CH32X035 physical app view must exclude reserved media");
ASSERT(ORIGIN(RAM) == 0x20000000 && LENGTH(RAM) ==
       (DEFINED(__manekey_pmp_openpgp) ? 16K : (DEFINED(__manekey_pmp) ? 14K : 20K)),
       "CH32X035 machine RAM must exclude any U-mode window");
ASSERT(LOADADDR(.data) + SIZEOF(.data) <= LENGTH(FLASH),
       "CH32X035 data LOAD exceeds app Flash");
ASSERT(ADDR(.uninit) + SIZEOF(.uninit) + _heap_size
       + (_max_hart_id + 1) * _hart_stack_size <= _stack_start,
       "CH32X035 static RAM overlaps reserved heap/stack");
