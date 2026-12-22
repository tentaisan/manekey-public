
use core::cell::RefCell;
use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
#[cfg(not(feature = "esp32c6-rsa-v3"))]
use esp_hal::rsa::operand_sizes::Op4096;
use esp_hal::{
    Blocking,
    peripherals::RSA,
    rsa::{Rsa, RsaModularExponentiation, operand_sizes::Op2048},
};
use zeroize::Zeroize;

#[path = "rsa_wait.rs"]
mod rsa_wait;

// This is an operational watchdog, not a proven maximum computation time.
const MODEXP_TIMEOUT_MS: u64 = 10_000;

static ENGINE: Mutex<CriticalSectionRawMutex, RefCell<Option<Rsa<'static, Blocking>>>> =
    Mutex::new(RefCell::new(None));












pub fn initialize(peripheral: RSA<'static>) {
    let mut rsa = Rsa::new(peripheral);
    // The original ESP32 has neither control in its v1 peripheral.
    #[cfg(not(feature = "esp32-rsa-v1"))]
    {
        rsa.disable_constant_time(false);
        rsa.search_acceleration(false);
    }
    let mut a = [0u32; 128];
    let mut e = [0u32; 128];
    let mut n = [0u32; 128];
    let mut rr = [0u32; 128];
    let mut out = [0u32; 128];
    a[0] = 3;
    e[0] = 5;
    n[0] = 17;
    rr[0] = 1;
    #[cfg(not(feature = "esp32c6-rsa-v3"))]
    let widths = &[256, 512][..];
    #[cfg(feature = "esp32c6-rsa-v3")]
    let widths = &[256][..];
    for &width in widths {
        out.fill(0);
        if !calculate(&mut rsa, &a, &e, &n, &rr, &mut out, width) {
            core::mem::forget(rsa);
            panic!("RSA accelerator KAT timeout");
        }
        assert!(
            out[0] == 5 && out[1..].iter().all(|x| *x == 0),
            "RSA accelerator KAT"
        );
    }
    ENGINE.lock(|cell| {
        let mut engine = cell.borrow_mut();
        assert!(engine.is_none(), "RSA accelerator already initialized");
        *engine = Some(rsa);
    });
}

fn calculate(
    rsa: &mut Rsa<'_, Blocking>,
    a: &[u32; 128],
    e: &[u32; 128],
    n: &[u32; 128],
    rr: &[u32; 128],
    out: &mut [u32; 128],
    width: usize,
) -> bool {
    let mut inv = 1u32;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(n[0].wrapping_mul(inv)));
    }
    if width == 256 {
        let mut operation = RsaModularExponentiation::<Op2048, _>::new(
            rsa,
            (&e[..64]).try_into().unwrap(),
            (&n[..64]).try_into().unwrap(),
            inv.wrapping_neg(),
        );
        operation.start_exponentiation(
            (&a[..64]).try_into().unwrap(),
            (&rr[..64]).try_into().unwrap(),
        );
        if !wait_for_idle() {
            return false;
        }
        read_and_clear(&mut out[..64]);
    } else {
        #[cfg(feature = "esp32c6-rsa-v3")]
        return false;
        #[cfg(not(feature = "esp32c6-rsa-v3"))]
        {
            let mut operation =
                RsaModularExponentiation::<Op4096, _>::new(rsa, e, n, inv.wrapping_neg());
            operation.start_exponentiation(a, rr);
            if !wait_for_idle() {
                return false;
            }
            read_and_clear(out);
        }
    }
    true
}

fn read_and_clear(out: &mut [u32]) {
    // Match the pinned HAL's clear_interrupt/read_out/clear_secrets, but
    // without its second unbounded idle wait. Only called after idle is seen,
    // while this adapter exclusively owns the peripheral.
    let regs = RSA::regs();
    #[cfg(not(feature = "esp32-rsa-v1"))]
    regs.int_clr().write(|w| w.int_clr().set_bit());
    #[cfg(feature = "esp32-rsa-v1")]
    regs.interrupt().write(|w| w.interrupt().set_bit());
    for (reg, word) in regs.z_mem_iter().zip(out.iter_mut()) {
        *word = reg.read().bits();
    }
    for reg in regs.x_mem_iter() {
        reg.write(|w| unsafe { w.bits(0) });
    }
    for reg in regs.y_mem_iter() {
        reg.write(|w| unsafe { w.bits(0) });
    }
    for reg in regs.z_mem_iter() {
        reg.write(|w| unsafe { w.bits(0) });
    }
    for reg in regs.m_mem_iter() {
        reg.write(|w| unsafe { w.bits(0) });
    }





}

fn wait_for_idle() -> bool {
    let started = esp_hal::time::Instant::now();
    // Read-only status access while this adapter exclusively owns the engine;
    // this matches the pinned HAL's low_level::is_idle for each peripheral.
    rsa_wait::wait_until_idle(
        || {
            #[cfg(all(not(feature = "esp32-rsa-v1"), not(feature = "esp32c6-rsa-v3")))]
            {
                RSA::regs().idle().read().idle().bit_is_set()
            }
            #[cfg(feature = "esp32c6-rsa-v3")]
            {
                RSA::regs().query_idle().read().query_idle().bit_is_set()
            }
            #[cfg(feature = "esp32-rsa-v1")]
            {
                RSA::regs().interrupt().read().interrupt().bit_is_set()
            }
        },
        || started.elapsed().as_millis() >= MODEXP_TIMEOUT_MS,
    )
}

fn request_live() -> bool {
    #[cfg(all(
        feature = "ap-rsa-hw-cooperative-base",
        not(any()                             )
    ))]
    {
        unsafe extern "C" {
            fn manekey_s3_rsa_request_live() -> u32;
        }
        // The S3 binary supplies a trusted mailbox liveness check.
        unsafe { manekey_s3_rsa_request_live() != 0 }
    }
    #[cfg(not(all(
        feature = "ap-rsa-hw-cooperative-base",
        not(any()                             )
    )))]
    {
        true
    }
}

// Pointers are five 512-byte buffers owned by the Mbed TLS adapter.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_external_modexp(
    a: *const u8,
    e: *const u8,
    n: *const u8,
    rr: *const u8,
    out: *mut u8,
    width: usize,
) -> i32 {
    if a.is_null()
        || e.is_null()
        || n.is_null()
        || rr.is_null()
        || out.is_null()
        || (width != 256 && width != 512)
        || (cfg!(feature = "esp32c6-rsa-v3") && width != 256)
    {
        return -1;
    }
    if !request_live() {
        // SAFETY: validated output and width follow the callback contract.
        unsafe { core::ptr::write_bytes(out, 0, width) };
        return -1;
    }
    let mut rsa = match ENGINE.lock(|cell| cell.borrow_mut().take()) {
        Some(rsa) => rsa,
        None => {
            // SAFETY: validated output and width follow the callback contract.
            unsafe { core::ptr::write_bytes(out, 0, width) };
            return -1;
        }
    };


    let mut words = [[0u32; 128]; 5];
    for (index, ptr) in [a, e, n, rr].into_iter().enumerate() {
        // SAFETY: the adapter supplies initialized, readable `width`-byte buffers.
        let bytes = unsafe { core::slice::from_raw_parts(ptr, width) };
        for (dst, chunk) in words[index].iter_mut().zip(bytes.chunks_exact(4)) {
            *dst = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
    }
    let [a, e, n, rr, result] = &mut words;







    if !calculate(&mut rsa, a, e, n, rr, result, width) {
        words.zeroize();
        // SAFETY: the caller supplied a writable buffer of `width` bytes.
        unsafe { core::ptr::write_bytes(out, 0, width) };
        // The hardware may still be running. Keep it powered and unavailable;
        // dropping the HAL guard could reset or power down a live operation.
        core::mem::forget(rsa);
        return -1;
    }







    if !request_live() {
        words.zeroize();
        // SAFETY: the caller supplied a writable buffer of `width` bytes.
        unsafe { core::ptr::write_bytes(out, 0, width) };
        ENGINE.lock(|cell| *cell.borrow_mut() = Some(rsa));
        return -1;
    }
    // SAFETY: the adapter supplies a distinct, writable `width`-byte result buffer.
    let output = unsafe { core::slice::from_raw_parts_mut(out, width) };
    for (dst, value) in output.chunks_exact_mut(4).zip(result.iter()) {
        dst.copy_from_slice(&value.to_le_bytes());
    }
    words.zeroize();
    ENGINE.lock(|cell| *cell.borrow_mut() = Some(rsa));
    0
}
