ASSERT(ORIGIN(FLASH) == 0x2000, "candidate bootloader reservation changed");
ASSERT(ORIGIN(FLASH) + LENGTH(FLASH) <= 0x3E000, "candidate media reservation overlaps app");
ASSERT(ORIGIN(RAM) + LENGTH(RAM) == 0x20008000, "candidate SRAM layout changed");
