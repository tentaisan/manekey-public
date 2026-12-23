/* Secure-only sizing experiment. This is not a startup or attribution plan. */
ENTRY(mg24_heap_start)
EXTERN(MG24_APPLICATION_PROPERTIES);
EXTERN(manekey_mg24_tz_ctap manekey_mg24_tz_apdu manekey_mg24_tz_ble_event
       manekey_mg24_tz_ble_pump manekey_mg24_tz_ble_notify manekey_mg24_tz_uart
       manekey_mg24_tz_clock manekey_mg24_tz_ble_receipt);
MEMORY {
  FLASH (rx) : ORIGIN = 0x08006000, LENGTH = 0x6a000
  NSC (rx) : ORIGIN = 0x08098000, LENGTH = 0x2000
  CODE (rx) : ORIGIN = 0x20000008, LENGTH = 0x1ff8
  CONFIG (rw) : ORIGIN = 0x20014100, LENGTH = 0xf00
  STATE (rw) : ORIGIN = 0x20015000, LENGTH = 0x4000
  CONTEXT (rw) : ORIGIN = 0x20019000, LENGTH = 0x8000
  TRNG (rw) : ORIGIN = 0x20020000, LENGTH = 0x40
  HEAP (rw) : ORIGIN = 0x20021040, LENGTH = 0x3fc0
  RUST_HEAP (rw) : ORIGIN = 0x20025000, LENGTH = 0x8000
  RADIO_DMA (rw) : ORIGIN = 0x20030000, LENGTH = 0x480
}
SECTIONS {
  .vector_table : { KEEP(*(.vector_table)) } > FLASH
  .ram_text : ALIGN(4) {
    __ram_text_start = .;
    __msc_ram_start = .;
    KEEP(*(.ram_text))
    . = ALIGN(4); __msc_ram_end = .;
    *(.text.*IRQHandler .text.mg24_ble_pendsv .text.mg24_irqdiag* .text.mg24_uart_irq .text.fault)
    . = ALIGN(4); __ram_text_end = .;
  } > CODE AT> FLASH
  __ram_text_load = LOADADDR(.ram_text);
  __msc_ram_load = LOADADDR(.ram_text) + (__msc_ram_start - ADDR(.ram_text));
  .text : ALIGN(4) { KEEP(*(.text.mg24_heap_start)) *(.text*) . = ALIGN(4); } > FLASH
  .rodata : ALIGN(4) { *(.rodata*) . = ALIGN(4); } > FLASH
  .gnu.sgstubs ORIGIN(NSC) : ALIGN(32) { *(.gnu.sgstubs*) } > NSC
  .data : ALIGN(4) { __data_start = .; *(.data*) . = ALIGN(4); __data_end = .; } > CONFIG AT> FLASH
  __data_load = LOADADDR(.data);
  .radio_dma (NOLOAD) : ALIGN(4) {
    __radio_dma_start = .; *(.bss.ll_radioTxBuffer) KEEP(*(.radio_dma.rx))
    __radio_bufc_start = .;
    KEEP(*(.bss.RAILINT_0fe56eb32da459784ec9172f0de0fba4))
    __radio_bufc_end = .; . = ALIGN(4); __radio_dma_end = .;
  } > RADIO_DMA
  .bss (NOLOAD) : ALIGN(4) { __bss_start = .; *(.bss*) *(COMMON) . = ALIGN(4); __bss_end = .; } > STATE
  .ble_context (NOLOAD) : ALIGN(8) {
    __ble_context_start = .; KEEP(*(.ble_context)) . = ALIGN(8); __ble_context_end = .;
  } > CONTEXT
  .tz_trng_transfer (NOLOAD) : ALIGN(4) { KEEP(*(.tz_trng_transfer)) } > TRNG
  .composite_heap (NOLOAD) : ALIGN(8) {
    __ManeKeyRustHeapBase = .; KEEP(*(.composite_heap)) __ManeKeyRustHeapLimit = .;
  } > RUST_HEAP
  /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) }
}
__ManeKeyCHeapBase = ORIGIN(HEAP);
__ManeKeyCHeapLimit = ORIGIN(HEAP) + LENGTH(HEAP);
__ManeKeyStackBottom = 0x20002000;
__ManeKeyInitialStack = 0x20014000;
__ManeKeyTraceStart = __ManeKeyInitialStack;
__ManeKeyTrustZoneUnqualified = 1;
ASSERT(__ram_text_end <= __ManeKeyStackBottom, "RAM code overlaps stack");
ASSERT(__ManeKeyTraceStart + 0x100 <= ORIGIN(CONFIG), "trace overlaps config");
ASSERT(__data_end <= ORIGIN(STATE), "config overlaps state");
ASSERT(__bss_end <= ORIGIN(CONTEXT), "state overlaps context");
ASSERT(__ble_context_end <= __ManeKeyCHeapBase, "context overlaps heap");
ASSERT(__ble_context_end <= ORIGIN(TRNG), "context overlaps TRNG transfer");
ASSERT(ORIGIN(TRNG) + LENGTH(TRNG) <= __ManeKeyCHeapBase, "TRNG transfer overlaps heap");
ASSERT(SIZEOF(.tz_trng_transfer) == 44, "TRNG transfer missing or changed");
ASSERT(__ManeKeyRustHeapLimit <= 0x20030000, "Secure allocation overlaps NS RAM");
ASSERT(SIZEOF(.gnu.sgstubs) <= LENGTH(NSC), "NSC window overflow");
