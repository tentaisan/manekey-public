/* Leave the remaining RRAM outside the BLE application image. */
MEMORY
{
  FLASH : ORIGIN = 0x00000000, LENGTH = 0x0016c000
  RAM : ORIGIN = 0x20000000, LENGTH = 256K
}
