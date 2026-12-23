
#[cfg(target_arch = "arm")]
use crate::se_command::{Mailbox, OWNER, Transaction};
#[cfg(target_arch = "arm")]
use core::ptr::{read_volatile, write_volatile};
#[cfg(target_arch = "arm")]
struct Registers;
#[cfg(target_arch = "arm")]
impl Mailbox for Registers {
    fn read(&mut self, offset: usize) -> u32 {
        unsafe { read_volatile((0x4c00_0000 + offset) as *const u32) }
    }
    fn write(&mut self, offset: usize, value: u32) {
        unsafe { write_volatile((0x4c00_0000 + offset) as *mut u32, value) };
    }
}



fn buffers_disjoint(words: usize, len: usize, response: usize) -> bool {
    if words == 0 || response == 0 || words & 3 != 0 || response & 3 != 0 || !(3..=7).contains(&len)
    {
        return false;
    }
    let Some(words_end) = words.checked_add(len * 4) else {
        return false;
    };
    let Some(response_end) = response.checked_add(4) else {
        return false;
    };
    words_end <= response || response_end <= words
}







#[unsafe(no_mangle)]
#[cfg(target_arch = "arm")]
pub unsafe extern "C" fn manekey_mg24_se_execute(
    words: *const u32,
    len: usize,
    response: *mut u32,
) -> u32 {
    if !buffers_disjoint(words as usize, len, response as usize) {
        return 0;
    }
    unsafe {
        *response = 0;
    }
    let exception: u32;
    unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
    let Some(lease) = OWNER.acquire_thread(exception) else {
        return 0;
    };
    let words = unsafe { core::slice::from_raw_parts(words, len) };
    cortex_m::asm::dsb();
    let result = Transaction::new().execute(&mut Registers, words, 1_000_000);
    let Ok(status) = result else {


        loop {
            core::hint::spin_loop();
        }
    };
    cortex_m::asm::dsb();
    unsafe {
        *response = status;
        lease.complete();
    }
    1
}
