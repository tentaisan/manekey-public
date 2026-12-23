INCLUDE "memory.x"
/* Only the BLE-less PMP experiment may reclaim post-boot RAM. */
MEMORY {
  h2_app_ram (RW) : ORIGIN = ORIGIN(RAM), LENGTH = LENGTH(RAM) + LENGTH(dram2_seg)
}
REGION_ALIAS("ROTEXT", ROM);
REGION_ALIAS("RODATA", ROM);
REGION_ALIAS("RWTEXT", h2_app_ram);
REGION_ALIAS("RWDATA", h2_app_ram);
REGION_ALIAS("RTC_FAST_RWTEXT", RTC_FAST);
REGION_ALIAS("RTC_FAST_RWDATA", RTC_FAST);
INCLUDE "esp32h2.x"
INCLUDE "hal-defaults.x"
ASSERT(SIZEOF(.dram2_uninit) == 0, "H2 PMP RAM overlaps dram2 allocation");

SECTIONS {
  .h2_pmp_private (NOLOAD) : ALIGN(16) {
    __h2_pmp_private_start = .;
    KEEP(*(.h2_pmp_private .h2_pmp_private.*));
    KEEP(*(.h2_pmp_trap_stack .h2_pmp_trap_stack.*));
    . = ALIGN(16);
    __h2_pmp_private_end = .;
  } > RWDATA
} INSERT AFTER .bss;
