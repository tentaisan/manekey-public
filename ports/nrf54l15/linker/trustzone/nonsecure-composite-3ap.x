/* Non-secure UART frontend paired with the Secure 3AP image. */
MEMORY {
  FLASH : ORIGIN = 0x50000, LENGTH = 0x11c000
  RAM : ORIGIN = 0x20020000, LENGTH = 0x1d000
  SHARED : ORIGIN = 0x2003d000, LENGTH = 0x3000
}
SECTIONS {
  .nrf54l15_shared (NOLOAD) : ALIGN(4) { KEEP(*(.nrf54l15_shared)); } > SHARED
} INSERT AFTER .bss;
