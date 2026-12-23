SECTIONS
{
    .pmp_user 0x0000D000 :
    {
        KEEP(*(.pmp_user))
        . = 0x0000E000;
    } > FLASH
}
INSERT AFTER .data;
ASSERT(LOADADDR(.data) + SIZEOF(.data) <= ADDR(.pmp_user),
       "M-mode Flash overlaps the U-mode code window");
ASSERT(ADDR(.pmp_user) == 0x0000D000 && SIZEOF(.pmp_user) == 4096,
       "U-mode code window changed");
ASSERT(_stack_start == (DEFINED(__manekey_pmp_openpgp) ? 0x20004000 : 0x20003800),
       "M-mode stack must end before U-mode RAM");
