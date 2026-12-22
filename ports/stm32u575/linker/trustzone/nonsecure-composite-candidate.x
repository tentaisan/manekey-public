/* Experimental larger gateway window; both TrustZone images must select it. */
MEMORY {
  FLASH  : ORIGIN = 0x08100000, LENGTH = 984K
  RAM    : ORIGIN = 0x20040000, LENGTH = 496K
  SHARED : ORIGIN = 0x200bc000, LENGTH = 16K
}
__composite_shared_start = 0x200bc000;
SECTIONS {
  .tz_shared (NOLOAD) : ALIGN(8) { KEEP(*(.tz_shared)); } > SHARED
} INSERT AFTER .bss;
