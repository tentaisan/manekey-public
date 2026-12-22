use core::ptr::{read_volatile, write_volatile};
use manekey_mg24::{se_command::OWNER, storage_observation::Observation};

// Keep the reservation and interrupt mask if completion cannot be confirmed.
pub(super) fn observe_completion() -> bool {
    cortex_m::interrupt::disable();
    let Some(reservation) = OWNER.reserve_storage_thread(0) else {
        return false;
    };
    let clocks = unsafe { read_volatile(0x50008068 as *const u32) };
    if clocks & 0x4000 == 0 {
        core::mem::forget(reservation);
        return false;
    }
    // Borrow only the host mailbox clock under its shared exclusive reservation.
    // All SE users in this explicit image use the bounded shared owner.
    let borrowed = clocks & 0x400 == 0;
    if borrowed {
        unsafe { write_volatile(0x50009068 as *mut u32, 0x400) };
    }
    cortex_m::asm::dsb();
    let idle = unsafe { Observation::current() }.is_ok()
        && unsafe { read_volatile(0xb802000c as *const u32) } & 0xcf000000 == 0
        && unsafe { read_volatile(0x4003001c as *const u32) } & 0x37 == 0
        && unsafe { read_volatile(0x4003000c as *const u32) } & 1 == 0;
    if !idle {
        core::mem::forget(reservation);
        return false;
    }
    if borrowed {
        unsafe { write_volatile(0x5000a068 as *mut u32, 0x400) };
        cortex_m::asm::dsb();
        if unsafe { read_volatile(0x50008068 as *const u32) } != clocks {
            core::mem::forget(reservation);
            return false;
        }
    }
    drop(reservation);
    // SdkControl admitted only PRIMASK=0; restore that state before resume BGAPI.
    unsafe { cortex_m::interrupt::enable() };
    true
}
