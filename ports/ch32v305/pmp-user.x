ENTRY(ch32v305_user_entry)
MEMORY
{
    RX (rx)  : ORIGIN = 0x00030000, LENGTH = 8K
    RW (rw)  : ORIGIN = 0x20006800, LENGTH = 6K
}
SECTIONS
{
    .text : ALIGN(4)
    {
        KEEP(*(.text.user_entry))
        *(.text .text.* .rodata .rodata.* .srodata .srodata.*)
    } > RX
    .pmp_check 0x00031F00 : ALIGN(4)
    {
        KEEP(*(.pmp_check.code))
    } > RX
    .data : ALIGN(4)
    {
        *(.data .data.* .sdata .sdata.* .got .got.*)
    } > RW
    .bss (NOLOAD) : ALIGN(4)
    {
        *(.bss .bss.* .sbss .sbss.* COMMON)
    } > RW
    /DISCARD/ : { *(.eh_frame .eh_frame.* .eh_frame_hdr) }
}
ASSERT(SIZEOF(.data) == 0, "U-mode image must not rely on initialized writable sections");
ASSERT(ADDR(.text) + SIZEOF(.text) <= ADDR(.pmp_check), "U-mode frontend overlaps public probe");
ASSERT(ch32v305_pmp_public_probe == 0x00031F00, "U-mode probe entry moved");
ASSERT(ADDR(.bss) + SIZEOF(.bss) + 2048 <= ORIGIN(RW) + LENGTH(RW),
       "U-mode image must reserve at least 2 KiB of stack");
