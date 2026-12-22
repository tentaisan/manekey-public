/* Secure 3AP services and veneers for the paired UART image. */
MEMORY {
  FLASH : ORIGIN = 0, LENGTH = 0x4f000
  NSC : ORIGIN = 0x4f000, LENGTH = 0x1000
  RAM : ORIGIN = 0x20000000, LENGTH = 0x20000
}
SECTIONS {
  .nsc : ALIGN(32) { KEEP(*(.nsc)); } > NSC
} INSERT BEFORE .vector_table;
