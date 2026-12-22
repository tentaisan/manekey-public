SECTIONS
{
  .mpu_ram_flash : ALIGN(512)
  {
    __mpu_ram_flash_start = .;
    KEEP(*(.mpu_ram_flash));
    __mpu_ram_flash_code_end = .;
    . = __mpu_ram_flash_start + 512;
    __mpu_ram_flash_end = .;
  } > RAM AT > FLASH
}
INSERT BEFORE .data;
__mpu_ram_flash_load = LOADADDR(.mpu_ram_flash);
ASSERT(__mpu_ram_flash_code_end <= __mpu_ram_flash_end, "MPU RAM Flash function exceeds 512 bytes");

SECTIONS
{
  .mpu_shared (NOLOAD) : ALIGN(2048) { KEEP(*(.mpu_shared)); } > SHARED
  .mpu_psp (NOLOAD) : ALIGN(8) { KEEP(*(.mpu_psp)); } > PSP
}
INSERT AFTER .uninit;
ASSERT(SIZEOF(.uninit) == 0, "MPU profile requires explicit ownership for uninit memory");
ASSERT(SIZEOF(.mpu_shared) <= LENGTH(SHARED), "MPU card shared workspace exceeds 4 KiB");
ASSERT(SIZEOF(.mpu_psp) == LENGTH(PSP), "MPU PSP must preserve loader RAM");
