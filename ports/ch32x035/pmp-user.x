ENTRY(ch32x035_user_entry)
MEMORY
{
    RX (rx) : ORIGIN = 0x0000D000, LENGTH = 4K
    RW (rw) : ORIGIN = (DEFINED(__manekey_pmp_openpgp) ? 0x20004000 : 0x20003800),
              LENGTH = (DEFINED(__manekey_pmp_openpgp) ? 4K : 6K)
}
SECTIONS
{
    .text : ALIGN(4)
    {
        KEEP(*(.text.user_entry))
        *(.text .text.* .rodata .rodata.* .srodata .srodata.*)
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
ASSERT(ch32x035_user_entry == ORIGIN(RX), "unexpected U-mode entry");
ASSERT(SIZEOF(.data) == 0, "U-mode image must not require initialized writable data");
ASSERT(ADDR(.bss) + SIZEOF(.bss) + 2048 <= ORIGIN(RW) + LENGTH(RW),
       "U-mode code must leave 2 KiB for its stack");
