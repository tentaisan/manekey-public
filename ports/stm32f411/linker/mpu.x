MEMORY
{
  FLASH : ORIGIN = 0x08000000, LENGTH = 512K
  RAM : ORIGIN = 0x20000000, LENGTH = 80K
  SHARED : ORIGIN = 0x20014000, LENGTH = 32K
  PSP : ORIGIN = 0x2001c000, LENGTH = 16K
}
_stext = 0x08040000;
/* The inserted regions do not belong to the private MSP/heap. */
_stack_end = __euninit;
__sheap = __euninit;
SECTIONS
{
  .f411_setup_text : { *(.f411_setup_text) } > FLASH
  /* A read-only segment between executable sections prevents a LOAD spanning storage. */
  .f411_setup_end : { BYTE(0xff) } > FLASH
}
INSERT AFTER .vector_table;
ASSERT(ADDR(.f411_setup_end) + SIZEOF(.f411_setup_end) <= 0x08004000,
       "setup code overlaps credential storage");
SECTIONS
{
  .mpu_shared (NOLOAD) : { KEEP(*(.mpu_shared)); } > SHARED
  .mpu_psp (NOLOAD) : { KEEP(*(.mpu_psp)); } > PSP
}
/* Separate regions must not extend cortex-m-rt's contiguous BSS zero range. */
INSERT AFTER .uninit;
ASSERT(SIZEOF(.vector_table) <= 16K, "vector overlaps credential storage");
