/* Single-hart image must preserve every existing AP/backend media region. */
__pmp_flash_length = 0x394000;
__riscv_storage_start = 0x10394000;

INCLUDE runtime-pmp.x

ASSERT(ORIGIN(FLASH) + LENGTH(FLASH) == 0x10394000, "object media FLASH partition changed");
ASSERT(_max_hart_id == 0, "object media requires one active hart");
