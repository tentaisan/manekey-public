/* Build-only candidate; actual bootloader and media geometry remain unqualified. */
MEMORY
{
    FLASH : ORIGIN = 0x00002000, LENGTH = 240K
    RAM : ORIGIN = 0x20000000, LENGTH = 32K
}
