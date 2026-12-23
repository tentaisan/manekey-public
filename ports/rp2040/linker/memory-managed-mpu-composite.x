MEMORY {
    BOOT2 : ORIGIN = 0x10000000, LENGTH = 0x100
    FLASH : ORIGIN = 0x10000100, LENGTH = 0x1f9000 - 0x100
    RAM : ORIGIN = 0x20000000, LENGTH = 208K
    MPU_USER : ORIGIN = 0x20034000, LENGTH = 48K
}

EXTERN(BOOT2_FIRMWARE)

SECTIONS {
    .boot2 ORIGIN(BOOT2) : { KEEP(*(.boot2)); } > BOOT2
} INSERT BEFORE .text;

SECTIONS {
    .mpu_stack ORIGIN(MPU_USER) (NOLOAD) : { KEEP(*(.mpu_stack)); } > MPU_USER
    .mpu_shared 0x20038000 (NOLOAD) : { KEEP(*(.mpu_shared)); } > MPU_USER
} INSERT AFTER .uninit;

ASSERT(SIZEOF(.mpu_stack) == 16K, "MPU user stack size mismatch");
ASSERT(SIZEOF(.mpu_shared) == 32K, "MPU shared window size mismatch");
