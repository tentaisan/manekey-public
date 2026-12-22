/* Reserve S132, 64KiB media candidate, public bootloader and its settings. */
MEMORY
{
  FLASH : ORIGIN = 0x00026000, LENGTH = 248K
  RAM : ORIGIN = 0x20004000, LENGTH = 48K
}
