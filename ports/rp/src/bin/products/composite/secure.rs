
use super::*;
use manekey::{
    boundary::arm_trustzone,
    ctaphid::trusted::TrustedBackend,
    frontend::apdu::ApduHandler,
    security::{NONSECURE_SHARED_MEMORY, trusted_call_error_status},
};
use trusted_boundary::{operation, status};




struct Frontends {
    fido: UsbBackend,
    apdu: UsbApduBackend,
}
static ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "rp-composite-tz-ble-polling-experimental")]
static APPLICATIONS_READY: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "rp-composite-tz-ble-polling-experimental")]
pub fn mark_applications_ready() {
    APPLICATIONS_READY.store(true, Ordering::Release);
}
static mut FRONTENDS: *mut Frontends = core::ptr::null_mut();
#[cfg(feature = "rp-composite-tz-ble-bond-experimental")]
// Initialized on core0 before core1 starts; gateway access is serialized by ACTIVE.
static mut BOND_CACHE: *mut (u32, [u8; manekey::transport::ble::BLE_BOND_RECORD_LEN]) =
    core::ptr::null_mut();
#[cfg(feature = "rp-composite-tz-ble-bond-pairing-experimental")]
static BOND_UPDATES: manekey::boundary::mailbox::CompactMailboxEndpoint<
    { manekey::transport::ble::BLE_BOND_RECORD_LEN },
    0,
    { manekey::transport::ble::BLE_BOND_RECORD_LEN },
> = manekey::boundary::mailbox::CompactMailboxEndpoint::new();
#[cfg(feature = "rp-composite-tz-ble-bond-pairing-experimental")]
// Only the core0 runtime loop dereferences this flash owner.
static mut BOND_STORE: *mut manekey_rp::platform::rp::storage::SharedBleBondFlashStorage<'static> =
    core::ptr::null_mut();
#[cfg(all(
    feature = "rp-composite-tz-ble-bond-pairing-experimental",
    not(feature = "rp-composite-tz-ble-polling-experimental")
))]
compile_error!("3AP TrustZone BLE pairing requires the polling runtime and core0 worker");

#[cfg(feature = "rp-composite-tz-ble-bond-pairing-experimental")]
fn update_bond_on_core0(operation: u32, input: &[u8]) -> u32 {
    use manekey::boundary::{
        ble_bond_gateway as bond,
        mailbox::{MailboxState, WorkerMailbox},
    };
    if !APPLICATIONS_READY.load(Ordering::Acquire)
        || cortex_m::peripheral::SCB::vect_active()
            != cortex_m::peripheral::scb::VectActive::ThreadMode
    {
        return bond::STATUS_FAILED;
    }
    if BOND_UPDATES.submit_operation(operation, input).is_err() {
        return bond::STATUS_FAILED;
    }
    cortex_m::asm::sev();
    loop {
        match BOND_UPDATES.state() {
            Ok(MailboxState::ResponseReady) => {
                return BOND_UPDATES
                    .take_status_response(&mut [])
                    .map(|(status, _)| status)
                    .unwrap_or(bond::STATUS_FAILED);
            }
            Ok(_) => cortex_m::asm::wfe(),
            Err(_) => return bond::STATUS_FAILED,
        }
    }
}

#[cfg(feature = "rp-composite-tz-ble-bond-pairing-experimental")]
pub fn pump_bond_update() {
    use manekey::boundary::{
        ble_bond_gateway as bond,
        mailbox::{MailboxState, WorkerMailbox, WorkerSession},
    };
    if BOND_UPDATES.state() != Ok(MailboxState::RequestReady) {
        return;
    }
    let mut input = [0u8; manekey::transport::ble::BLE_BOND_RECORD_LEN];
    if let Ok((session, len)) = BOND_UPDATES.begin(&mut input) {
        let status = match unsafe { BOND_STORE.as_mut() } {
            Some(store) => bond::process_update(store, session.operation(), &input[..len]),
            None => bond::STATUS_FAILED,
        };
        input.fill(0);
        let _ = session.publish_status_response(status, &[]);
        cortex_m::asm::sev();
    }
}

fn fault_marker(code: u32, address: *const u32) -> ! {
    // Public fault flags only; never expose a frame, key or application RAM.
    unsafe {
        let flags = address.read_volatile();
        (0x2008_1ff8 as *mut u32).write_volatile(flags);
        let fault_address = if code == 0x5346_4155 && flags & 0x40 != 0 {
            Some(0xe000_ede8 as *const u32)
        } else if code != 0x5346_4155 && flags & 0x8000 != 0 {
            Some(0xe000_ed38 as *const u32)
        } else {
            None
        };
        if let Some(register) = fault_address {
            (0x2008_1ff4 as *mut u32).write_volatile(register.read_volatile());
        }
        (0x2008_1ffc as *mut u32).write_volatile(code);
    }
    loop {
        cortex_m::asm::wfi();
    }
}
#[cortex_m_rt::exception]
fn SecureFault() {
    fault_marker(0x5346_4155, 0xe000_ede4 as *const u32);
}
#[cortex_m_rt::exception]
fn BusFault() {
    fault_marker(0x5342_4641, 0xe000_ed28 as *const u32);
}
#[cortex_m_rt::exception]
unsafe fn HardFault(_frame: &cortex_m_rt::ExceptionFrame) -> ! {
    fault_marker(0x5348_4641, 0xe000_ed28 as *const u32)
}
struct Lease;
impl Drop for Lease {
    fn drop(&mut self) {


        ACTIVE.store(false, Ordering::Release);
    }
}
fn lease() -> Option<Lease> {
    ACTIVE
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .ok()
        .map(|_| Lease)
}
fn reclaim(frontends: &mut Frontends) {
    frontends.fido.reclaim_cancelled();
    FIDO_BUSY.store(frontends.fido.is_busy(), Ordering::Release);
}
unsafe fn reject(pointer: u32, code: u32) -> u32 {
    // Only called after validating this descriptor's writable NS range.
    let descriptor = pointer as *mut trusted_boundary::TrustedCallDescriptor;
    unsafe {
        core::ptr::addr_of_mut!((*descriptor).response_len).write_volatile(0);
        core::ptr::addr_of_mut!((*descriptor).status).write_volatile(code);
    }
    code
}

core::arch::global_asm!(
    r#"
    .syntax unified
    .thumb
    .section .nsc,"ax",%progbits
    .balign 32
    .global composite_ctap_gateway
    .thumb_func
composite_ctap_gateway:
    sg
    b.w composite_ctap_entry
    .balign 32, 0
    .global composite_apdu_gateway
    .thumb_func
composite_apdu_gateway:
    sg
    b.w composite_apdu_entry
    .balign 32, 0
    .global composite_management_gateway
    .thumb_func
composite_management_gateway:
    sg
    b.w composite_management_entry
    .section .text.composite_gateway,"ax",%progbits
    .macro entry name, dispatch
    .thumb_func
\name:
    push {{r4, lr}}
    bl \dispatch
    pop {{r4, lr}}
    movs r1, #0
    movs r2, #0
    movs r3, #0
    movs r12, #0
    bxns lr
    .endm
    entry composite_ctap_entry, composite_ctap_dispatch
    entry composite_apdu_entry, composite_apdu_dispatch
    entry composite_management_entry, composite_management_dispatch
"#
);

#[cfg(feature = "rp-composite-tz-ble-bond-experimental")]
core::arch::global_asm!(
    r#"
    .syntax unified
    .thumb
    .section .nsc,"ax",%progbits
    .balign 32, 0
    .global composite_bond_gateway
    .thumb_func
composite_bond_gateway:
    sg
    b.w composite_bond_entry
    .section .text.composite_bond_gateway,"ax",%progbits
    .thumb_func
composite_bond_entry:
    push {{r4, lr}}
    bl composite_bond_dispatch
    pop {{r4, lr}}
    movs r1, #0
    movs r2, #0
    movs r3, #0
    movs r12, #0
    bxns lr
"#
);

#[cfg(feature = "rp-composite-tz-ble-bond-experimental")]
#[unsafe(no_mangle)]
unsafe extern "C" fn composite_bond_dispatch(operation: u32, pointer: u32) -> u32 {
    use cortex_m::cmse::{AccessType, TestTarget};
    use manekey::boundary::ble_bond_gateway as bond;
    use manekey::security::layout;
    use manekey::transport::ble::BLE_BOND_RECORD_LEN;
    let Some(_lease) = lease() else {
        return bond::STATUS_FAILED;
    };
    let Some(cache) = (unsafe { BOND_CACHE.as_mut() }) else {
        return bond::STATUS_FAILED;
    };
    if !bond::operation_permitted(
        operation,
        cfg!(feature = "rp-composite-tz-ble-bond-pairing-experimental"),
    ) {
        return bond::STATUS_DENIED;
    }
    #[cfg(feature = "rp-composite-tz-ble-bond-pairing-experimental")]
    if operation == bond::OP_CLEAR {
        if pointer != 0 {
            return bond::STATUS_INVALID;
        }
        let result = update_bond_on_core0(operation, &[]);
        if result == bond::STATUS_OK {
            cache.0 = bond::STATUS_NOT_FOUND;
            cache.1.fill(0);
        }
        return result;
    }
    if !matches!(operation, bond::OP_LOAD | bond::OP_STORE) {
        return bond::STATUS_DENIED;
    }
    let Some(end) = pointer.checked_add(BLE_BOND_RECORD_LEN as u32) else {
        return bond::STATUS_INVALID;
    };
    if pointer < layout::NONSECURE_RAM_START || end > layout::NONSECURE_RAM_END + 1 {
        return bond::STATUS_INVALID;
    }
    let Some(target) = TestTarget::check_range(
        pointer as *mut u32,
        BLE_BOND_RECORD_LEN,
        AccessType::NonSecure,
    ) else {
        return bond::STATUS_INVALID;
    };
    if !target.ns_read_and_writable() {
        return bond::STATUS_INVALID;
    }
    #[cfg(feature = "rp-composite-tz-ble-bond-pairing-experimental")]
    if operation == bond::OP_STORE {
        let mut encoded = [0u8; BLE_BOND_RECORD_LEN];
        unsafe {
            core::ptr::copy_nonoverlapping(
                pointer as *const u8,
                encoded.as_mut_ptr(),
                encoded.len(),
            );
        }
        let result = update_bond_on_core0(operation, &encoded);
        if result == bond::STATUS_OK {
            cache.0 = result;
            cache.1 = encoded;
        }
        encoded.fill(0);
        return result;
    }
    if cache.0 == bond::STATUS_OK {
        unsafe {
            core::ptr::copy_nonoverlapping(cache.1.as_ptr(), pointer as *mut u8, cache.1.len());
        }
    }
    cache.0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn composite_ctap_dispatch(pointer: u32) -> u32 {
    #[cfg(feature = "rp-composite-tz-ble-polling-experimental")]
    if !APPLICATIONS_READY.load(Ordering::Acquire) {
        return status::BUSY;
    }
    let Some(_lease) = lease() else {
        return status::BUSY;
    };
    let validated =
        match unsafe { arm_trustzone::read_trusted_call_in(NONSECURE_SHARED_MEMORY, pointer) } {
            Ok(value) => value,
            Err(error) => return trusted_call_error_status(error),
        };
    if !matches!(
        validated.descriptor.status,
        operation::SUBMIT_CBOR | operation::SUBMIT_U2F | operation::POLL | operation::CANCEL
    ) {
        return status::INVALID_OPERATION;
    }
    let Some(frontends) = (unsafe { FRONTENDS.as_mut() }) else {
        return status::BUSY;
    };
    reclaim(frontends);
    if matches!(
        validated.descriptor.status,
        operation::SUBMIT_CBOR | operation::SUBMIT_U2F
    ) && (AP_BUSY.load(Ordering::Acquire) || NATIVE.is_busy())
    {
        return unsafe { reject(pointer, status::BUSY) };
    }
    let result = unsafe {
        manekey::security::dispatch_validated_trusted_call(
            pointer,
            validated.descriptor,
            &mut frontends.fido,
        )
    };
    FIDO_BUSY.store(frontends.fido.is_busy(), Ordering::Release);
    result
}

#[unsafe(no_mangle)]
unsafe extern "C" fn composite_apdu_dispatch(pointer: u32) -> u32 {
    #[cfg(feature = "rp-composite-tz-ble-polling-experimental")]
    if !APPLICATIONS_READY.load(Ordering::Acquire) {
        return status::BUSY;
    }
    let Some(_lease) = lease() else {
        return status::BUSY;
    };
    let validated =
        match unsafe { arm_trustzone::read_apdu_call_in(NONSECURE_SHARED_MEMORY, pointer) } {
            Ok(value) => value,
            Err(error) => return trusted_call_error_status(error),
        };
    let Some(frontends) = (unsafe { FRONTENDS.as_mut() }) else {
        return status::BUSY;
    };
    reclaim(frontends);
    if validated.descriptor.status == operation::APDU_SUBMIT
        && (FIDO_BUSY.load(Ordering::Acquire) || NATIVE.is_busy())
    {
        return unsafe { reject(pointer, status::BUSY) };
    }
    let result = unsafe {
        arm_trustzone::dispatch_validated_apdu_call(
            pointer,
            validated.descriptor,
            &mut frontends.apdu,
            &mut (),
        )
    };
    AP_BUSY.store(frontends.apdu.owns_pending(&()), Ordering::Release);
    result
}

#[unsafe(no_mangle)]
unsafe extern "C" fn composite_management_dispatch(pointer: u32) -> u32 {
    #[cfg(feature = "rp-composite-tz-ble-polling-experimental")]
    if !APPLICATIONS_READY.load(Ordering::Acquire) {
        return status::BUSY;
    }
    let Some(_lease) = lease() else {
        return status::BUSY;
    };
    unsafe {
        manekey::boundary::management_gateway::dispatch_from_shared(
            NONSECURE_SHARED_MEMORY,
            pointer,
            |input, output| NATIVE.exchange(input, output),
        )
    }
}

pub fn start(
    core1: embassy_rp::Peri<'static, peripherals::CORE1>,
    #[cfg(feature = "rp-composite-tz-ble-bond-experimental")] flash: &'static SharedRpFlash<
        'static,
    >,
) {
    use embassy_rp::multicore::{Stack, spawn_core1};
    static FRONT: StaticCell<Frontends> = StaticCell::new();
    static STACK: StaticCell<Stack<16384>> = StaticCell::new();
    #[cfg(feature = "rp-composite-tz-ble-bond-experimental")]
    {
        use manekey::boundary::ble_bond_gateway as bond;
        use manekey_rp::platform::rp::storage::SharedBleBondFlashStorage;
        static CACHE: StaticCell<(u32, [u8; manekey::transport::ble::BLE_BOND_RECORD_LEN])> =
            StaticCell::new();
        let mut encoded = [0u8; manekey::transport::ble::BLE_BOND_RECORD_LEN];
        let status = bond::load_record(&mut SharedBleBondFlashStorage::new(flash), &mut encoded);
        unsafe { BOND_CACHE = CACHE.init((status, encoded)) };
        #[cfg(feature = "rp-composite-tz-ble-bond-pairing-experimental")]
        {
            static STORE: StaticCell<SharedBleBondFlashStorage<'static>> = StaticCell::new();
            unsafe { BOND_STORE = STORE.init(SharedBleBondFlashStorage::new(flash)) };
        }
    }
    // Only transport projections live on core1; Flash and application objects remain on core0.
    unsafe {
        FRONTENDS = FRONT.init(Frontends {
            fido: usb_backend(),
            apdu: usb_apdu_backend(),
        })
    };
    arm_security::configure_composite_frontend_access();
    unsafe {
        for index in 0..4 {
            (0x2008_1ff0 as *mut u32).add(index).write_volatile(0);
        }
        let mut core = cortex_m::Peripherals::steal();
        core.SCB
            .enable(cortex_m::peripheral::scb::Exception::SecureFault);
        core.SCB
            .enable(cortex_m::peripheral::scb::Exception::BusFault);
        arm_security::configure_arm_sau(&mut core.SAU);
    }
    let stack = STACK.init(Stack::new());





    spawn_core1(core1, stack, move || {
        assert_eq!(rp_pac::SIO.cpuid().read(), 1);

        // This module has private watermark state, exclusively used on core1.







        arm_security::grant_arm_fpu_to_nonsecure();
        arm_security::configure_composite_frontend_irqs();
        // Cortex-M system registers are core-local; no other core1 owner exists here.
        unsafe {
            let mut core = cortex_m::Peripherals::steal();
            core.SCB
                .enable(cortex_m::peripheral::scb::Exception::SecureFault);
            core.SCB
                .enable(cortex_m::peripheral::scb::Exception::BusFault);
            let vector = arm_security::read_nonsecure_vector();
            arm_security::handoff_arm_nonsecure(&mut core.SAU, vector)
        }
    });
}
