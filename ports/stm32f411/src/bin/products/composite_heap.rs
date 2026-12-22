#[global_allocator]
static ALLOCATOR: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();

const HEAP_BYTES: usize = if cfg!(any(
    any()                                     ,
    feature = "f411-direct-standalone",
    feature = "f411-dual-standalone"
)) {
    60 * 1024
} else {
    68 * 1024
};
static mut HEAP_BUDGET: [u8; HEAP_BYTES] = [0; HEAP_BYTES];

pub fn init() {
    // The firmware entry point calls this once before allocating.
    unsafe { ALLOCATOR.init(core::ptr::addr_of_mut!(HEAP_BUDGET) as usize, HEAP_BYTES) };
}
