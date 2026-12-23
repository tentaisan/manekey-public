/* Link-only sizing; SRAM attribution and real startup are not configured. */
ENTRY(manekey_mg24_tz_reset_link_only)
MEMORY {
  NS_FLASH (rx) : ORIGIN = 0x08167000, LENGTH = 0xd000
  NS_RAM (rw) : ORIGIN = 0x20030480, LENGTH = 0xfb80
}
PHDRS {
  ns_vectors PT_LOAD FLAGS(4);
  ns_text PT_LOAD FLAGS(5);
  ns_data PT_LOAD FLAGS(6);
  ns_bss PT_LOAD FLAGS(6);
}
SECTIONS {
  .ns_vectors : ALIGN(128) { KEEP(*(.ns_vectors)) } > NS_FLASH :ns_vectors
  .text : { *(.text*) *(.rodata*) } > NS_FLASH :ns_text
  .data : ALIGN(4) { __ns_data_start = .; *(.data*) . = ALIGN(4); __ns_data_end = .; } > NS_RAM AT> NS_FLASH :ns_data
  __ns_data_load = LOADADDR(.data);
  .bss (NOLOAD) : ALIGN(4) { __ns_bss_start = .; *(.bss*) *(COMMON) . = ALIGN(4); __ns_bss_end = .; } > NS_RAM :ns_bss
  /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) }
}
__ManeKeyTrustZoneUnqualified = 1;
__ManeKeyCompositeLinkOnly = 1;
ASSERT(ADDR(.ns_vectors) == ORIGIN(NS_FLASH), "NS vector placement changed");
ASSERT(SIZEOF(.ns_vectors) == 64, "NS core vector size changed");
ASSERT(__ns_bss_end <= 0x20034000, "NS static RAM overlaps reserved stack");
