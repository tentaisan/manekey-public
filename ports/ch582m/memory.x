ENTRY(_start)
MEMORY {
    /* The build selects the USB or USB+BLE application window. */
    CODE (rx) : ORIGIN = 0x00000000, LENGTH = __app_limit
    RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 32K
}
__stack_top = ORIGIN(RAM) + LENGTH(RAM) - (DEFINED(__pmp_layout) ? 6K : 0);

SECTIONS {
    .text : {
        KEEP(*(.init))
        *(.text .text.*)
        *(.srodata .srodata.* .rodata .rodata.* .sdata2 .sdata2.*)
        . = ALIGN(4);
    } > CODE
    /* Keep the PMP initializer in the final, M-only 4 KiB of the app window. */
    .data : AT(DEFINED(__pmp_layout) ? 0x00058000 :
               ALIGN(ADDR(.text) + SIZEOF(.text), ALIGNOF(.data))) {
        __data_start = .;
        PROVIDE(__global_pointer$ = . + 0x800);
        *(.highcode .highcode.* .highcode_lp .sdata .sdata.* .data .data.*)
        . = ALIGN(4);
        __data_end = .;
    } > RAM
    __data_load = LOADADDR(.data);
    .bss (NOLOAD) : ALIGN(4) {
        __bss_start = .;
        *(.sbss .sbss.* .bss .bss.*)
        . = ALIGN(4);
        __bss_end = .;
    } > RAM
    .pmp_user (DEFINED(__pmp_layout) ? 0x00054000 : .) : {
        KEEP(*(.pmp_user))
    } > CODE
    /DISCARD/ : { *(.eh_frame .eh_frame.*) }
}
ASSERT(__bss_end <= __stack_top - 6K, "CH582M needs a 6 KiB minimum stack reserve");
ASSERT(!DEFINED(__pmp_layout) || ADDR(.text) + SIZEOF(.text) <= 0x00054000,
       "CH582M machine image overlaps user code");
ASSERT(!DEFINED(__pmp_layout) || SIZEOF(.pmp_user) <= 16K,
       "CH582M user image exceeds its execute window");
ASSERT(LOADADDR(.data) + SIZEOF(.data) <= ORIGIN(CODE) + LENGTH(CODE),
       "CH582M data initializers exceed the application window");
