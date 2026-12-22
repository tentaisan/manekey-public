SECTIONS {
  .h2_pmp_user_data : ALIGN(16) {
    __h2_pmp_constants_start = .;
    *(.rodata..Lswitch.table.*)
    *(.rodata.cst*)
    . = ALIGN(16);
    __h2_pmp_constants_end = .;
    __h2_pmp_shared_start = .;
    KEEP(*(.c6_pmp_shared .c6_pmp_shared.*));
    KEEP(*(.h2_pmp_shared .h2_pmp_shared.*));
    . = ALIGN(16);
    __h2_pmp_shared_end = .;
    . = ALIGN(32);
    __h2_pmp_stack_start = .;
    KEEP(*(.h2_pmp_user_stack .h2_pmp_user_stack.*));
    . = ALIGN(16);
    __h2_pmp_stack_end = .;
  } > RWDATA
} INSERT BEFORE .trap;
INCLUDE "linker/linkall-no-memory.x"
_dram_data_start = ADDR(.data);
ASSERT(__h2_pmp_shared_end <= __h2_pmp_stack_start, "H2 PMP shared/stack overlap");
ASSERT(_stack_start - _stack_end >= 0x4000, "H2 PMP startup stack below 16 KiB");
