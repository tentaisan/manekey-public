/* Task firmware layout with fixed stack regions. */
ENTRY(mg24_heap_start)
EXTERN(MG24_APPLICATION_PROPERTIES);
MEMORY {
  FLASH (rx) : ORIGIN = 0x08006000, LENGTH = 0x138000
  CODE (rx) : ORIGIN = 0x20000008, LENGTH = 0x1ff8
  TASK_STACKS (rw) : ORIGIN = 0x20002000, LENGTH = 0x18000
  CONFIG (rw) : ORIGIN = 0x2001f080, LENGTH = 0xf80
  STATE (rw) : ORIGIN = 0x20020000, LENGTH = 0x9000
  CONTEXT (rw) : ORIGIN = 0x20029000, LENGTH = 0xa040
  HEAP (rw) : ORIGIN = 0x20033040, LENGTH = 0x3fc0
  RUST_HEAP (rw) : ORIGIN = 0x20037000, LENGTH = 0x8000
}
SECTIONS {
  .vector_table : { KEEP(*(.vector_table)) } > FLASH
  .ram_text : ALIGN(4) {
    __ram_text_start = .;
    *(.text.*IRQHandler .text.PendSV_Handler .text.SVC_Handler .text.SysTick_Handler
      .text.xPortSysTickHandler .text.fault)
    . = ALIGN(4); __msc_ram_start = .;
    KEEP(*(.msc_ram_text))
    . = ALIGN(4); __msc_ram_end = .;
    KEEP(*(.ram_text))
    . = ALIGN(4); __ram_text_end = .;
  } > CODE AT> FLASH
  __ram_text_load = LOADADDR(.ram_text);
  __msc_ram_load = __ram_text_load + (__msc_ram_start - __ram_text_start);
  .rtos_stacks (NOLOAD) : ALIGN(8) { KEEP(*(.rtos_stacks)) } > TASK_STACKS
  .text : ALIGN(4) { KEEP(*(.text.mg24_heap_start)) *(.text*) . = ALIGN(4); } > FLASH
  .rodata : ALIGN(4) { *(.rodata*) . = ALIGN(4); } > FLASH
  .data : ALIGN(4) { __data_start = .; *(.data*) . = ALIGN(4); __data_end = .; } > CONFIG AT> FLASH
  __data_load = LOADADDR(.data);
  .bss (NOLOAD) : ALIGN(4) { __bss_start = .; *(.bss*) *(COMMON) . = ALIGN(4); __bss_end = .; } > STATE
  .ble_context (NOLOAD) : ALIGN(8) {
    __ble_context_start = .; KEEP(*(.ble_context)) . = ALIGN(8); __ble_context_end = .;
  } > CONTEXT
  .composite_heap (NOLOAD) : ALIGN(8) {
    __ManeKeyRustHeapBase = .; KEEP(*(.composite_heap)) __ManeKeyRustHeapLimit = .;
  } > RUST_HEAP
  /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) }
}
__ManeKeyCHeapBase = ORIGIN(HEAP);
__ManeKeyCHeapLimit = ORIGIN(HEAP) + LENGTH(HEAP);
__ManeKeyStackBottom = 0x2001a000;
__ManeKeyInitialStack = 0x2001f000;
ASSERT(__ram_text_end <= ORIGIN(TASK_STACKS), "RAM handlers overlap task stacks");
ASSERT(SIZEOF(.rtos_stacks) == LENGTH(TASK_STACKS), "RTOS candidate stacks missing or wrong size");
ASSERT(ORIGIN(TASK_STACKS) + LENGTH(TASK_STACKS) == __ManeKeyStackBottom, "task stacks overlap MSP");
ASSERT(__data_end <= 0x20020000, "config overlaps DMA state");
ASSERT(__bss_end <= 0x20029000, "state exceeds RTOS experiment window");
ASSERT(__ble_context_end <= __ManeKeyCHeapBase, "BLE context overlaps heap");
ASSERT(__ManeKeyCHeapLimit == 0x20037000, "candidate heap boundary changed");
ASSERT(__ManeKeyRustHeapBase == __ManeKeyCHeapLimit, "Rust heap boundary changed");
ASSERT(__ManeKeyRustHeapLimit == 0x2003f000, "Rust heap size changed");
ASSERT(__ManeKeyInitialStack == 0x2001f000, "candidate stack overlaps markers");
