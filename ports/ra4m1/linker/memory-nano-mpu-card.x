/* Preserve the Nano R4 loader's top 256 RAM bytes. */
MEMORY
{
  FLASH : ORIGIN = 0x00004000, LENGTH = 208K
  RAM : ORIGIN = 0x20000000, LENGTH = 26K
  SHARED : ORIGIN = 0x20006800, LENGTH = 4K
  PSP : ORIGIN = 0x20007800, LENGTH = 0x700
}
_stack_end = ADDR(.bss) + SIZEOF(.bss);
