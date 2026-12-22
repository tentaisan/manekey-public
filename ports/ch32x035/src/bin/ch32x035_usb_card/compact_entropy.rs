use core::cell::RefCell;
use critical_section::Mutex;
use manekey::crypto_service::entropy::{EntropyError, EntropySource};
use manekey_ch32x035::entropy::Source;

static ENTROPY: Mutex<RefCell<Option<Source>>> = Mutex::new(RefCell::new(None));

pub(super) struct SharedEntropy;

pub(super) fn install(source: Source) -> SharedEntropy {
    critical_section::with(|cs| ENTROPY.borrow(cs).replace(Some(source)));
    SharedEntropy
}

impl EntropySource for SharedEntropy {
    fn fill_entropy(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {

        critical_section::with(|cs| {
            ENTROPY
                .borrow(cs)
                .borrow_mut()
                .as_mut()
                .ok_or(EntropyError::Unavailable)?
                .fill_entropy(out)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn p256_generate_random(out: *mut u8, size: u32) -> i32 {
    if out.is_null() || size != 32 {
        return -1;
    }

    let output = unsafe { core::slice::from_raw_parts_mut(out, 32) };
    if SharedEntropy.fill_entropy(output).is_ok() {
        0
    } else {
        -1
    }
}
