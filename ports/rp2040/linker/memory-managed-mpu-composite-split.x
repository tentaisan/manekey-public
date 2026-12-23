MEMORY {
    BOOT2 : ORIGIN = 0x10000000, LENGTH = 0x100
    /* Unprivileged code can execute only in the first MiB of XIP Flash. */
    FLASH : ORIGIN = 0x10000100, LENGTH = 0x100000 - 0x100
    RAM : ORIGIN = 0x20010000, LENGTH = 200K
    MPU_USER : ORIGIN = 0x20000000, LENGTH = 64K
}

EXTERN(BOOT2_FIRMWARE)
SECTIONS {
    .boot2 ORIGIN(BOOT2) : { KEEP(*(.boot2)); } > BOOT2
} INSERT BEFORE .text;
SECTIONS {
    .mpu_stack 0x2000c000 (NOLOAD) : { KEEP(*(.mpu_stack)); } > MPU_USER
    .mpu_shared ORIGIN(MPU_USER) (NOLOAD) : { KEEP(*(.mpu_shared)); } > MPU_USER
} INSERT AFTER .uninit;
ASSERT(SIZEOF(.mpu_stack) == 16K, "MPU user stack size mismatch");
ASSERT(SIZEOF(.mpu_shared) == 48K, "MPU shared window size mismatch");
