#![no_std]
#![no_main]




#[cfg(all(feature = "composite-entry-candidate", not(feature = "composite-tz-entry-offline")))]
mod composite_entry;
#[cfg(feature = "composite-tz-entry-offline")]
#[path = "composite_tz_entry.rs"]
mod composite_entry;
#[cfg(feature = "composite-tz-entry-offline")]
mod storage_completion;
#[cfg(feature = "ble-flash-runtime-probe")]
mod flash_vectors;









mod se_rng;
#[path = "../../se_rng_transaction.rs"]
mod se_rng_transaction;
use manekey_mg24::random_owner::RandomOwner;
use se_rng::RawSource;
use zeroize::Zeroize;

// The serialized owner is shared by product Thread-mode entropy requests.
static OWNER: RandomOwner<RawSource> = RandomOwner::new();

#[cfg(feature = "ble-gatt-runtime-probe")]
#[derive(Clone)]
struct BleEntropy;
#[cfg(feature = "ble-gatt-runtime-probe")]
impl manekey::crypto_service::entropy::EntropySource for BleEntropy {
    fn fill_entropy(
        &mut self,
        output: &mut [u8],
    ) -> Result<(), manekey::crypto_service::entropy::EntropyError> {
        let exception: u32;
        unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
        OWNER.fill_thread(exception, output)
    }
}



#[cfg(feature = "up-physical")]
type BlePresence = manekey_mg24::ui::PhysicalPresence;


#[cfg(feature = "up-physical")]
type BleObserver = manekey::user_interface::UiPresenceObserver<
    manekey::presence::NoPresenceObserver,
    manekey::user_interface::TouchPromptLed,
>;























#[cfg(feature = "ble-gatt-runtime-probe")]
#[unsafe(no_mangle)]
extern "C" fn manekey_mg24_ble_ui_start() -> u32 {
    // Composite authorization and operation deadlines use the same UI clock.
    #[cfg(any(feature = "up-physical", feature = "composite-entry-candidate"))]
    {
        unsafe extern "C" { fn manekey_mg24_ui_init() -> u32; }
        if unsafe { manekey_mg24_ui_init() } != 1 { return 1; }
    }
    0
}

// Explicitly uninitialized: boot must use in-place constructors before borrowing.
// No default byte pattern is treated as a valid dispatcher or session.














// Absolute size symbols measure the target ABI without allocating secret state.










unsafe extern "C" {
    fn psa_crypto_init() -> i32;
    fn psa_generate_random(output: *mut u8, size: usize) -> i32;
    fn mbedtls_psa_crypto_free();
    #[cfg(feature = "ble-ram-runtime-probe")]
    fn manekey_mg24_ble_vectors_install() -> i32;
    #[cfg(feature = "ble-ram-runtime-probe")]
    fn manekey_mg24_ble_ram_run(link: *mut core::ffi::c_void) -> u32;




}
#[cfg(feature = "ble-gatt-runtime-probe")]
#[unsafe(no_mangle)]
unsafe extern "C" fn manekey_mg24_ble_register_profile(
    output: *mut manekey_mg24::ble_gatt::Handles,
) -> u32 {
    use manekey_mg24::ble_gatt::{Handles, Profile, register_fido};
    unsafe extern "C" {
        fn manekey_mg24_gatt_register(p: *const Profile, out: *mut Handles, abort: *mut u32)
        -> u32;
    }
    if output.is_null() {
        return 0x21;
    }
    match unsafe { register_fido(manekey_mg24_gatt_register, 20) } {
        Ok(handles) => {
            unsafe { output.write(handles) };
            0
        }
        Err((status, abort)) => {
            mark(2, abort);
            status
        }
    }
}

fn isolated_thread() -> bool {
    let exception: u32;
    unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
    cortex_m::register::primask::read().is_inactive() && exception == 0
}

#[cfg(feature = "ble-gatt-runtime-probe")]
#[unsafe(no_mangle)]
unsafe extern "C" fn manekey_mg24_ble_advertising(
    advertisement: *mut u8,
    advertisement_length: *mut usize,
    scan: *mut u8,
    scan_length: *mut usize,
) -> u32 {
    if advertisement.is_null()
        || advertisement_length.is_null()
        || scan.is_null()
        || scan_length.is_null()
    {
        return 0x21;
    }
    // SDK-owner C lends disjoint 31-byte buffers and length outputs synchronously.
    let result = unsafe {
        manekey_mg24::ble_gatt::advertising_data(
            core::slice::from_raw_parts_mut(advertisement, 31),
            core::slice::from_raw_parts_mut(scan, 31),
        )
    };
    match result {
        Ok((a, s)) => {
            unsafe {
                advertisement_length.write(a);
                scan_length.write(s);
            }
            0
        }
        Err(_) => 0x21,
    }
}

























































































































































#[unsafe(no_mangle)]
unsafe extern "C" fn manekey_mg24_random_fill(output: *mut u8, size: usize) -> i32 {
    if output.is_null() || size > isize::MAX as usize {
        return -1;
    }
    // The audited C shim lends a valid exclusive output buffer synchronously.
    let output = unsafe { core::slice::from_raw_parts_mut(output, size) };
    if !cfg!(feature = "ble-thread-rng-probe") && !isolated_thread() {
        output.zeroize();
        return -1;
    }
    let exception: u32;
    unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
    if OWNER.fill_thread(exception, output).is_ok() {
        0
    } else {
        -1
    }
}














#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.mg24_heap_start")]
#[cfg(feature = "ble-flash-runtime-probe")]
pub unsafe extern "C" fn mg24_heap_start() -> ! {
    core::arch::naked_asm!(
        "cpsid i", "ldr r0, =__ManeKeyInitialStack", "msr msp, r0",
        "ldr r0, =__ram_text_load", "ldr r1, =__ram_text_start", "ldr r2, =__ram_text_end",
        "2:", "cmp r1, r2", "bhs 3f", "ldr r3, [r0], #4", "str r3, [r1], #4", "b 2b",
        "3:", "ldr r0, =__data_load", "ldr r1, =__data_start", "ldr r2, =__data_end",
        "4:", "cmp r1, r2", "bhs 5f", "ldr r3, [r0], #4", "str r3, [r1], #4", "b 4b",
        "5:", "ldr r0, =__bss_start", "ldr r1, =__bss_end", "movs r2, #0",
        "6:", "cmp r0, r1", "bhs 7f", "str r2, [r0], #4", "b 6b",
        "7:", "dsb sy", "isb sy", "b {main}", main = sym run,
    );
}

fn mark(index: usize, value: u32) {
    #[cfg(feature = "composite-tz-secure-layout-offline")]
    let base = 0x2001_4000;
    #[cfg(not(feature = "composite-tz-secure-layout-offline"))]
    let base = 0x2001_f000;
    unsafe { core::ptr::write_volatile((base + index * 4) as *mut u32, value) };
}
fn random(bytes: &mut [u8]) -> i32 {
    unsafe { psa_generate_random(bytes.as_mut_ptr(), bytes.len()) }
}
fn require(ok: bool, stage: u32) {
    if !ok {
        mark(1, stage);
        stop();
    }
}
fn run() -> ! {
    #[cfg(feature = "composite-tz-entry-offline")]
    unsafe {
        // This NOLOAD FIFO is initialized before radio or DMA starts.
        core::ptr::write_bytes(manekey_mg24::composite_tz_mpu::NS_DMA_START as *mut u8, 0, 1152);
    }
    #[cfg(feature = "ble-ram-runtime-probe")]
    for index in 0..16 {
        mark(index, 0);
    }
    mark(0, 0x4d47_5201);
    mark(1, 0);
    mark(2, 0);
    mark(3, 0);
    require(isolated_thread(), 0xe0);
    #[cfg(feature = "ble-ram-runtime-probe")]
    require(unsafe { manekey_mg24_ble_vectors_install() } == 1, 0xec);
    let mut first = [0u8; 64];
    #[cfg(not(feature = "composite-rtos-entry-offline"))]
    let mut second = [0u8; 64];
    require(random(&mut first) == -137, 0xe1);
    // Only the existing bounded TRNG transaction is permitted; no SDK SE owner.
    let dp = unsafe { efr32mg24_hal::pac::Peripherals::steal() };
    dp.cmu_s.clken1().modify(|_, w| w.semailboxhost().set_bit());
    #[cfg(all(feature = "composite-entry-candidate", not(feature = "composite-tz-entry-offline")))]
    {
        // Observe reset-state engines before changing the volatile DMA fence;
        // no SDK, radio or SE transaction has been started on this path.
        dp.cmu_s.clken0().modify(|_, w| w.ldma().set_bit().radioaes().set_bit());
        dp.cmu_s.clken1().modify(|_, w| w.msc().set_bit().smu().set_bit());
        dp.cmu_s.radioclkctrl().modify(|r, w| unsafe { w.bits(r.bits() | 1) });
        cortex_m::asm::dsb();
        require(unsafe { manekey_mg24::storage_observation::Observation::current() }.is_ok(), 0xf6);
        require(unsafe { manekey_mg24::dma_fence::manekey_mg24_ble_dma_fence_install() } == 1, 0xf7);
    }
    #[cfg(feature = "composite-entry-candidate")]
    unsafe { composite_entry::initialize_heap() };





    #[cfg(feature = "composite-entry-candidate")]
    require(unsafe { composite_entry::boot(dp.msc_s, dp.cmu_s) }, 0xf5);
    let Ok(()) = OWNER.initialize(RawSource::new()) else {
        mark(1, 0xe2);
        stop();
    };
    #[cfg(not(feature = "composite-rtos-entry-offline"))]
    {
        require(unsafe { psa_crypto_init() } == 0, 0xe3);
        require(random(&mut first) == 0 && random(&mut second) == 0, 0xe4);
        let valid = first.iter().any(|b| *b != 0) && first != second;
        first.zeroize();
        second.zeroize();
        require(valid, 0xe5);
    }
    #[cfg(all(feature = "hse-es256-offline-arm", feature = "composite-entry-candidate", not(feature = "composite-rtos-entry-offline")))]
    require(manekey_mg24::se_es256_candidate::offline_public_self_test(), 0xe0);
    #[cfg(feature = "ble-ram-runtime-probe")]
    run_ble();









































}


















































































































































#[cfg(all(feature = "composite-entry-candidate", not(feature = "composite-rtos-entry-offline")))]
fn run_ble() -> ! {
    unsafe { composite_entry::run() }
}
#[cfg(feature = "composite-rtos-entry-offline")]
fn run_ble() -> ! {
    unsafe extern "C" { fn manekey_mg24_rtos_launch() -> !; }
    unsafe { manekey_mg24_rtos_launch() }
}
fn stop() -> ! {
    loop {
        core::hint::spin_loop();
    }
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    mark(1, 0xef);
    stop()
}
