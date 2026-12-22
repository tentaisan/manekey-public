INCLUDE memory.x
/* Provides weak aliases (cf. PROVIDED) for device specific interrupt handlers */
/* This will usually be provided by a device crate generated using svd2rust (see `device.x`) */
INCLUDE device.x

PROVIDE(_stext = ORIGIN(REGION_TEXT));
PROVIDE(_stack_start = ORIGIN(REGION_STACK) + LENGTH(REGION_STACK));
PROVIDE(_max_hart_id = 0);
PROVIDE(_hart_stack_size = 2K);
PROVIDE(_heap_size = 0);

/* fault handlers */
PROVIDE(InstructionMisaligned = ExceptionHandler);
PROVIDE(InstructionFault = ExceptionHandler);
PROVIDE(IllegalInstruction = ExceptionHandler);
PROVIDE(Breakpoint = ExceptionHandler);
PROVIDE(LoadMisaligned = ExceptionHandler);
PROVIDE(LoadFault = ExceptionHandler);
PROVIDE(StoreMisaligned = ExceptionHandler);
PROVIDE(StoreFault = ExceptionHandler);;
PROVIDE(UserEnvCall = ExceptionHandler);
PROVIDE(MachineEnvCall = ExceptionHandler);

/* core interrupt handlers */
PROVIDE(NonMaskableInt = DefaultHandler);
PROVIDE(SysTick = DefaultHandler);
PROVIDE(Software = DefaultHandler);

PROVIDE(Exception = _exception_handler);

PROVIDE(DefaultHandler = DefaultInterruptHandler);
PROVIDE(ExceptionHandler = DefaultExceptionHandler);

/* # Interrupt vectors */
EXTERN(__CORE_INTERRUPTS);
EXTERN(__EXTERNAL_INTERRUPTS); /* `static` variable similar to `__EXCEPTIONS` */

ENTRY(_start)

SECTIONS
{
    .vector_table ORIGIN(FLASH) :
    {
        KEEP(*(SORT_NONE(.init)))
        . = ALIGN(4);
        /* core interrupts table's first entry is omitted, occupied by the init jump instruction */
        KEEP(*(.vector_table.core_interrupts));
        KEEP(*(.vector_table.external_interrupts));
        KEEP(*(.vector_table.exceptions));
        *(.trap .trap.rust)
    } >FLASH AT>FLASH

    /* Code in the qualified extension is reached through the boot execution window. */
    .exttext : ALIGN(4)
    {
        *(.rodata .rodata.* .srodata .srodata.*);
        *(.text.*runtime*open_card_handler* .text.*make_credential* .text.*credential_management* .text.*client_pin* .text.*sha2* .text.*p256* .text.*primeorder* .text.*ecdsa* .text.*aes* .text.*mldsa*);
    } >EXT AT>EXT

    .text : ALIGN(4)
    {
        . = ALIGN(4);
        KEEP(*(SORT_NONE(.handle_reset)))
        *(.init.rust)
        *(.text .text.*)
        *(.highcode .highcode.*);
        *(.pmp_machine_rodata .pmp_machine_rodata.*)
    } >FLASH AT>FLASH

    .rodata : ALIGN(4)
    {
        *(.srodata .srodata.*);
        *(.rodata .rodata.*);
        . = ALIGN(4);
    } >FLASH AT>FLASH

    .data : ALIGN(4)
    {
        _data_lma = LOADADDR(.data);
        PROVIDE(_data_vma = .);
        PROVIDE( __global_pointer$ = . + 0x800 );
        *(.sdata .sdata.* .sdata2 .sdata2.*);
        *(.data .data.*);
        . = ALIGN(4);
        PROVIDE( _edata = .);
    } >RAM AT>EXT

    .pmp_user 0x00030000 : AT(0x00030000)
    {
        KEEP(*(.pmp_user))
    } >EXT

    .bss (NOLOAD) : ALIGN(4)
    {
        PROVIDE( _sbss = .);
        . = ALIGN(512);
        KEEP(*(.bss.usb_dma));
        *(.sbss .sbss.* .bss .bss.*);
        PROVIDE( _ebss = .);
    } >RAM

    .uninit (NOLOAD) : ALIGN(4)
    {
        *(.uninit .uninit.*);
    } >RAM

    .stack _stack_start (NOLOAD) :
    {
        . = ALIGN(4);
        PROVIDE(_stack_top = . );
    } >RAM

    .got (INFO) :
    {
        KEEP(*(.got .got.*));
    }

    .eh_frame (INFO) : { KEEP(*(.eh_frame)) }
    .eh_frame_hdr (INFO) : { *(.eh_frame_hdr) }
}

ASSERT(!DEFINED(__ch32v305_pmp) ||
       (SIZEOF(.pmp_user) > 0 && LOADADDR(.data) + SIZEOF(.data) <= ADDR(.pmp_user)
        && LOADADDR(.pmp_user) == ADDR(.pmp_user)
        && ADDR(.pmp_user) + SIZEOF(.pmp_user) <= 0x00032000),
       "CH32V305 user image overlaps machine LOAD or leaves the qualified extension");
PROVIDE(__pmp_machine_stack = ORIGIN(RAM) + LENGTH(RAM) - 6K);
ASSERT(!DEFINED(__ch32v305_pmp) ||
       ADDR(.uninit) + SIZEOF(.uninit) + 5K <= __pmp_machine_stack,
       "CH32V305 PMP machine runtime requires a 5 KiB minimum stack window");
