
use core::{
    mem::MaybeUninit,
    sync::atomic::{AtomicBool, Ordering},
};
use manekey::application::ObjectError;

#[global_allocator]
static ALLOCATOR: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
#[repr(align(8))]
struct Heap([u8; 32768]);
static mut HEAP: Heap = Heap([0; 32768]);
static INITIALIZED: AtomicBool = AtomicBool::new(false);
static mut OWNER: MaybeUninit<nrf54l15::composite_owner::Owner> = MaybeUninit::uninit();

pub(super) fn initialize(
    rram: &'static nrf54l15::storage::Nrf54SharedRram,
    rng: nrf54l15::entropy::SharedNrf54Rng,
) -> Result<&'static mut nrf54l15::composite_owner::Owner, ObjectError> {
    if INITIALIZED.swap(true, Ordering::AcqRel) {
        return Err(ObjectError::Denied);
    }
    unsafe {
        ALLOCATOR.init(core::ptr::addr_of_mut!(HEAP.0).cast::<u8>() as usize, 32768);
        nrf54l15::composite_owner::open_existing(&mut *core::ptr::addr_of_mut!(OWNER), rram, rng)
    }
}
