/* 3AP candidate: keep the heap in internal DRAM and preserve a contiguous stack. */
INCLUDE "memory.x"

MEMORY {
  ap_app_dram (RW) : ORIGIN = ORIGIN(dram_seg), LENGTH = LENGTH(dram_seg) + LENGTH(dram2_seg) - 0x10000
  ap_heap_dram (RW) : ORIGIN = ORIGIN(ap_app_dram) + LENGTH(ap_app_dram), LENGTH = 0x10000
}

REGION_ALIAS("ROTEXT", irom_seg);
REGION_ALIAS("RWTEXT", iram_seg);
REGION_ALIAS("RODATA", drom_seg);
REGION_ALIAS("RWDATA", ap_app_dram);
REGION_ALIAS("RTC_FAST_RWTEXT", rtc_fast_iram_seg);
REGION_ALIAS("RTC_FAST_RWDATA", rtc_fast_dram_seg);

INCLUDE "esp32s2.x"
INCLUDE "hal-defaults.x"

SECTIONS {
  .ml_dsa_heap (NOLOAD) : ALIGN(4) {
    KEEP(*(.ml_dsa_heap))
  } > ap_heap_dram
}

ASSERT(SIZEOF(.dram2_uninit) == 0, "3AP stack overlaps reclaimed DRAM2 data");
ASSERT(SIZEOF(.ml_dsa_heap) == 0x10000, "3AP heap must be exactly 64 KiB");
ASSERT(_stack_start - _stack_end >= 0x20000, "3AP requires at least 128 KiB stack reservation");
