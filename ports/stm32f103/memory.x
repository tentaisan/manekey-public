/* Bring-up image bounded by the STM32F103x8 nominal Flash and SRAM. */
MEMORY {
  FLASH : ORIGIN = 0x08000000, LENGTH = 64K
  RAM   : ORIGIN = 0x20000000, LENGTH = 20K
}
