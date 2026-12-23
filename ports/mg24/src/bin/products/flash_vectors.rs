//! Loader-facing application vectors and metadata.
core::arch::global_asm!(
    ".section .vector_table,\"a\",%progbits",
    ".balign 4",
    ".word __ManeKeyInitialStack",
    ".word mg24_heap_start",
    ".rept 11",
    ".word mg24_flash_fault",
    ".endr",
    ".word 0", // Reserved word 13 is bound to metadata by the artifact gate.
    ".word mg24_flash_fault",
    ".word mg24_flash_fault",
);

#[used]
#[unsafe(no_mangle)]
static MG24_APPLICATION_PROPERTIES: [u32; 20] = [
    0xfa79_b713,
    0xb7dd_25c9,
    0xe0cf_f3ad,
    0xb814_b6f1,
    0x0201,
    0,
    0xffff_ffff,
    0x10,
    1,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
];

#[unsafe(no_mangle)]
extern "C" fn mg24_flash_fault() -> ! {
    cortex_m::interrupt::disable();
    loop {
        cortex_m::asm::nop();
    }
}
