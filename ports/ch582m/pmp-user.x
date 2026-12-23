ENTRY(ch582m_user_entry)
MEMORY {
    RX (rx) : ORIGIN = 0x00054000, LENGTH = 16K
    RW (rw) : ORIGIN = 0x20006800, LENGTH = 6K
}
SECTIONS {
    .text : ALIGN(4) {
        KEEP(*(.text.user_probe))
        . = ORIGIN(RX) + 64;
        KEEP(*(.text.user_entry))
        *(.text .text.* .rodata .rodata.* .srodata .srodata.*)
    } > RX
    .data : ALIGN(4) {
        *(.data .data.* .sdata .sdata.* .got .got.*)
    } > RW
    .bss (NOLOAD) : ALIGN(4) {
        *(.bss .bss.* .sbss .sbss.* COMMON)
    } > RW
    /DISCARD/ : { *(.eh_frame .eh_frame.* .eh_frame_hdr) }
}
ASSERT(SIZEOF(.data) == 0, "CH582M U-mode requires zero-initialized writable memory");
ASSERT(ADDR(.bss) + SIZEOF(.bss) + 1792 <= ORIGIN(RW) + LENGTH(RW),
       "CH582M U-mode must reserve at least 1792 bytes of stack");
