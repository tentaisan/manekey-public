#![no_std]
#![no_main]



use core::sync::atomic::{AtomicBool, Ordering};
use manekey::ctaphid::{
    entropy::HmacDrbgEntropy,
    pin_uv_auth::{JournaledPinUvAuthStorage, StoredPinUvAuthProvider},
    storage::Storage,
    trusted::TrustedDispatcher,
    user_verification::UnavailableUserVerification,
};
use manekey_stm32u575::crypto::ClientPinCrypto;
use manekey_stm32u575::key_store::Keys;
use manekey_stm32u575::{
    secure_hal::{PrivateFlash, SecureClock, SecureEntropy},
    storage::{Journal, SharedFlash},
    trustzone,
};
use static_cell::StaticCell;


#[cfg(feature = "composite-media-link-fixture")]
#[global_allocator]
static FIXTURE_HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
#[cfg(feature = "composite-media-link-fixture")]
static mut FIXTURE_HEAP_STORAGE: [core::mem::MaybeUninit<u8>; 112 * 1024] =
    [core::mem::MaybeUninit::uninit(); 112 * 1024];

#[cfg(feature = "composite-media-rsa-link-fixture")]
#[inline(never)]
fn link_rsa_fixture(
    rsa: &mut manekey_mbedtls_rsa::MbedRsa<SecureEntropy>,
    entropy: &mut SecureEntropy,
    key: &[u8],
    input: &[u8],
    out: &mut [u8],
) {
    use manekey::crypto_service::{SignatureAlgorithm, SignatureBackend};
    let alg = SignatureAlgorithm::Rs2562048;
    let _ = core::hint::black_box(rsa.generate_key(alg, entropy, out));
    let _ = core::hint::black_box(rsa.public_key(alg, key, out));
    let _ = core::hint::black_box(rsa.sign(alg, key, input, out));
    let _ = core::hint::black_box(rsa.private_block(alg, key, input, out));
    let _ = core::hint::black_box(rsa.sign_digest_info(alg, key, input, out));
    let _ = core::hint::black_box(rsa.decrypt_pkcs1v15(alg, key, input, out));
    let _ = core::hint::black_box(rsa.sign_pss256(alg, key, input, out));
    let _ = core::hint::black_box(rsa.public_modulus(alg, key, out));
}

#[cfg(feature = "composite-media-link-fixture")]
static COMPOSITE_FLASH: manekey_stm32u575::composite_flash::SharedCompositeFlash =
    critical_section::Mutex::new(core::cell::RefCell::new(
        manekey_stm32u575::secure_hal::CompositeFlash,
    ));

#[cfg(feature = "composite-media-link-fixture")]
fn link_media_fixture() -> Result<(), manekey::application::ObjectError> {
    use manekey_stm32u575::composite_flash::{Provider, open_existing_openpgp, open_existing_piv};
    #[cfg(feature = "composite-media-rsa-link-fixture")]
    let piv_rsa = manekey_mbedtls_rsa::MbedRsa::new(SecureEntropy);
    #[cfg(not(feature = "composite-media-rsa-link-fixture"))]
    let piv_rsa = manekey::crypto_service::rsa::NoRsa;
    #[cfg(feature = "composite-media-rsa-link-fixture")]
    let pgp_rsa = manekey_mbedtls_rsa::MbedRsa::new(SecureEntropy);
    #[cfg(not(feature = "composite-media-rsa-link-fixture"))]
    let pgp_rsa = manekey::crypto_service::rsa::NoRsa;
    let piv = open_existing_piv(
        Provider(&COMPOSITE_FLASH),
        SecureEntropy,
        SecureClock::new(),
        piv_rsa,
    )?;
    let pgp = open_existing_openpgp(Provider(&COMPOSITE_FLASH), SecureEntropy, pgp_rsa)?;
    use manekey::frontend::apdu::ApduHandler;
    use manekey_platform_support::composite::{Applications, NoObserver, router};
    let mut applications = Applications::<_, _, NoObserver>::new(piv, pgp);
    let mut router = router::<_, _, NoObserver, 4096>();
    core::hint::black_box(router.handle_apdu(&mut applications, &[0, 0xa4, 4, 0]));
    Ok(())
}

#[cfg(feature = "composite-worker-link-fixture")]
type FixtureRsa = manekey_mbedtls_rsa::MbedRsa<SecureEntropy>;
#[cfg(feature = "composite-worker-link-fixture")]
type FixturePiv = manekey_stm32u575::composite_flash::Piv<SecureEntropy, SecureClock, FixtureRsa>;
#[cfg(feature = "composite-worker-link-fixture")]
type FixturePgp = manekey_stm32u575::composite_flash::OpenPgp<
    manekey::crypto_service::entropy::GuardedEntropy<SecureEntropy>,
    FixtureRsa,
>;
#[cfg(feature = "composite-worker-link-fixture")]
type FixtureApps = manekey_platform_support::composite::Applications<FixturePiv, FixturePgp>;
#[cfg(feature = "composite-worker-link-fixture")]
type FixtureWorker = manekey::boundary::apdu_mailbox::Worker<
    manekey_platform_support::composite::Router<FixturePiv, FixturePgp>,
    FixtureApps,
    { trusted_boundary::APDU_REQUEST_MAX as usize },
    { trusted_boundary::APDU_RESPONSE_MAX as usize },
>;
#[cfg(feature = "composite-worker-runtime-candidate")]
static WORKER: StaticCell<FixtureWorker> = StaticCell::new();
#[cfg(feature = "composite-worker-runtime-candidate")]
static WORKER_PTR: core::sync::atomic::AtomicPtr<FixtureWorker> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
#[cfg(feature = "composite-worker-runtime-candidate")]
static WORKER_ENTERED: AtomicBool = AtomicBool::new(false);










































#[cfg(all(
    feature = "composite-setup-link-fixture",
    feature = "composite-worker-runtime-candidate"
))]
static SETUP_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "composite-management-gateway-link-fixture")]
static SETUP_QUEUE: manekey_platform_support::composite_maintenance::Shared =
    manekey_platform_support::composite_maintenance::Shared::new();
#[cfg(feature = "composite-management-owner-candidate")]
struct SetupState {
    request: Option<manekey_platform_support::composite_maintenance::NativeRequest>,
    presence: manekey_stm32u575::secure_hal::PhysicalPresence,
    released: manekey::presence::StableRelease,
    closed: bool,
}
#[cfg(feature = "composite-management-owner-candidate")]
#[used]
#[unsafe(no_mangle)]
pub static U575_COMPOSITE_SETUP_OWNER_PRESENT: u8 = 0;
#[cfg(feature = "trustzone-usb")]
#[used]
#[unsafe(no_mangle)]
pub static U575_SECURE_USB_SETUP_PRESENT: u8 = 0;
#[cfg(feature = "composite-management-owner-candidate")]
static SETUP_STATE: StaticCell<SetupState> = StaticCell::new();
#[cfg(feature = "composite-management-owner-candidate")]
static mut SETUP_STATE_PTR: *mut SetupState = core::ptr::null_mut();
#[cfg(feature = "composite-management-owner-candidate")]
static SETUP_TICK_ENTERED: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "composite-apdu-gateway-link-fixture")]
fn setup_active() -> bool {
    #[cfg(all(
        feature = "composite-setup-link-fixture",
        feature = "composite-worker-runtime-candidate"
    ))]
    {
        SETUP_ACTIVE.load(Ordering::Acquire)
    }
    #[cfg(not(all(
        feature = "composite-setup-link-fixture",
        feature = "composite-worker-runtime-candidate"
    )))]
    {
        false
    }
}

#[cfg(feature = "composite-worker-link-fixture")]
#[inline(never)]
fn link_worker_fixture() -> Result<FixtureWorker, manekey::application::ObjectError> {
    use manekey_platform_support::composite::{Applications, NoObserver, router};
    use manekey_stm32u575::composite_flash::{Provider, open_existing_openpgp, open_existing_piv};
    let piv = open_existing_piv(
        Provider(&COMPOSITE_FLASH),
        SecureEntropy,
        SecureClock::new(),
        manekey_mbedtls_rsa::MbedRsa::new(SecureEntropy),
    )?;
    let pgp = open_existing_openpgp(
        Provider(&COMPOSITE_FLASH),
        manekey::crypto_service::entropy::GuardedEntropy::new(SecureEntropy, pgp_entropy_live),
        manekey_mbedtls_rsa::MbedRsa::new(SecureEntropy),
    )?;
    let applications = Applications::<_, _, NoObserver>::new(piv, pgp);
    Ok(manekey::boundary::apdu_mailbox::Worker::new(
        router::<_, _, NoObserver, 4096>(),
        applications,
    ))
}

#[cfg(feature = "composite-worker-link-fixture")]
#[inline(never)]
fn link_worker_pump_fixture(
    worker: &mut FixtureWorker,
) -> Result<bool, manekey::boundary::mailbox::MailboxError> {
    worker.pump(&APDU_SHARED, apdu_clock)
}

#[cfg(feature = "composite-setup-link-fixture")]
#[inline(never)]
fn link_setup_fixture(
    queue: &manekey_platform_support::composite_maintenance::Shared,
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
    session: &manekey::authorization::AuthorizationSession,
    grant: manekey::authorization::AuthorizationGrant,
    now_ms: u64,
) -> Result<bool, manekey::application::ObjectError> {
    use manekey::application::ApplicationId;
    use manekey_platform_support::object_media::deferred_maintenance;
    use manekey_stm32u575::composite_flash::{
        OBJECT_CAPACITY, Provider, SNAPSHOT_BANK_SIZE, openpgp_layout, piv_layout,
    };
    match request.owner {
        ApplicationId::Piv => Ok(deferred_maintenance::initialize_piv::<
            _,
            _,
            _,
            _,
            _,
            SNAPSHOT_BANK_SIZE,
            OBJECT_CAPACITY,
        >(
            queue,
            request,
            Provider(&COMPOSITE_FLASH),
            piv_layout(),
            SecureEntropy,
            SecureClock::new(),
            manekey_mbedtls_rsa::MbedRsa::new(SecureEntropy),
            session,
            grant,
            now_ms,
        )?
        .is_some()),
        ApplicationId::OpenPgp => Ok(deferred_maintenance::initialize_openpgp::<
            _,
            _,
            _,
            _,
            SNAPSHOT_BANK_SIZE,
            OBJECT_CAPACITY,
        >(
            queue,
            request,
            Provider(&COMPOSITE_FLASH),
            openpgp_layout(),
            SecureEntropy,
            manekey_mbedtls_rsa::MbedRsa::new(SecureEntropy),
            session,
            grant,
            now_ms,
        )?
        .is_some()),
        _ => Err(manekey::application::ObjectError::Denied),
    }
}

#[cfg(all(
    feature = "composite-setup-link-fixture",
    feature = "composite-worker-runtime-candidate"
))]
#[inline(never)]
fn link_guarded_setup_fixture(
    queue: &manekey_platform_support::composite_maintenance::Shared,
    request: &manekey_platform_support::composite_maintenance::NativeRequest,
    session: &manekey::authorization::AuthorizationSession,
    grant: manekey::authorization::AuthorizationGrant,
    now_ms: u64,
) -> Result<bool, manekey::application::ObjectError> {
    use manekey::{application::ObjectError, frontend::apdu::ApduHandler};
    if ENTERED
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return Err(ObjectError::Denied);
    }
    let fido = unsafe { BACKEND };
    let apdu = unsafe { APDU_BACKEND };
    let available = !fido.is_null()
        && !apdu.is_null()
        && !unsafe { (&*fido).is_busy() }
        && !unsafe { (&*apdu).owns_pending(&()) }
        && WORKER_ENTERED
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok();
    if !available {
        ENTERED.store(false, Ordering::Release);
        return Err(ObjectError::Denied);
    }
    SETUP_ACTIVE.store(true, Ordering::Release);
    ENTERED.store(false, Ordering::Release);
    struct Lease;
    impl Drop for Lease {
        fn drop(&mut self) {
            SETUP_ACTIVE.store(false, Ordering::Release);
            WORKER_ENTERED.store(false, Ordering::Release);
        }
    }
    let _lease = Lease;
    let result = link_setup_fixture(queue, request, session, grant, now_ms);
    if matches!(result, Ok(true)) && WORKER_PTR.load(Ordering::Acquire).is_null() {
        initialize_worker();
    }
    result
}

#[cfg(feature = "physical-up")]
type Presence = manekey_stm32u575::secure_hal::PhysicalPresence;
#[cfg(not(feature = "physical-up"))]
type Presence = manekey::presence::AlwaysPresent;
type Dispatcher = TrustedDispatcher<
    Journal,
    Presence,
    UnavailableUserVerification,
    StoredPinUvAuthProvider<JournaledPinUvAuthStorage<Journal>, ClientPinCrypto, SecureClock>,
    Keys,
    HmacDrbgEntropy<SecureEntropy>,
    manekey::user_interface::UiPresenceObserver<
        manekey::presence::NoPresenceObserver,
        manekey::user_interface::TouchPromptLed,
    >,
>;
static DISPATCHER: StaticCell<Dispatcher> = StaticCell::new();
static mut BACKEND: *mut Dispatcher = core::ptr::null_mut();

#[inline(never)]
fn initialize_fido() {
    static FLASH: StaticCell<SharedFlash> = StaticCell::new();
    let flash = FLASH.init(critical_section::Mutex::new(core::cell::RefCell::new(
        PrivateFlash,
    )));
    let mut entropy = SecureEntropy;
    let mut records = Storage::new(Journal::credentials(flash));
    let keys =
        manekey_stm32u575::key_store::open(flash, &mut entropy, &mut records).expect("key store");
    #[cfg(feature = "physical-up")]
    let presence = manekey_stm32u575::secure_hal::physical_presence();
    #[cfg(not(feature = "physical-up"))]
    let presence = manekey::presence::AlwaysPresent;
    let backend = DISPATCHER.init(
        TrustedDispatcher::new_with_transports_and_presence_observer(
            records,
            presence,
            UnavailableUserVerification,
            StoredPinUvAuthProvider::new_with_crypto_and_clock(
                JournaledPinUvAuthStorage::new(Journal::pin(flash)),
                manekey_stm32u575::crypto::client_pin_crypto(),
                SecureClock::new(),
            ),
            keys,
            HmacDrbgEntropy::new(entropy).unwrap(),
            manekey::transport::USB_TRANSPORTS,
            manekey::user_interface::UiPresenceObserver::new(
                manekey::presence::NoPresenceObserver,
                manekey::user_interface::TouchPromptLed::new(
                    manekey_stm32u575::secure_hal::led_on,
                    manekey_stm32u575::secure_hal::led_off,
                ),
            ),
        ),
    );
    unsafe { BACKEND = backend };
}

#[cfg(feature = "composite-worker-runtime-candidate")]
#[inline(never)]
fn initialize_worker() {
    use manekey_platform_support::composite::{Applications, NoObserver, router};
    use manekey_stm32u575::composite_flash::{Provider, open_existing_openpgp, open_existing_piv};


    let Ok(piv) = open_existing_piv(
        Provider(&COMPOSITE_FLASH),
        SecureEntropy,
        SecureClock::new(),
        manekey_mbedtls_rsa::MbedRsa::new(SecureEntropy),
    ) else {


        return;
    };


    let Ok(pgp) = open_existing_openpgp(
        Provider(&COMPOSITE_FLASH),
        manekey::crypto_service::entropy::GuardedEntropy::new(SecureEntropy, pgp_entropy_live),
        manekey_mbedtls_rsa::MbedRsa::new(SecureEntropy),
    ) else {


        return;
    };


    let worker = WORKER.init_with(|| {
        manekey::boundary::apdu_mailbox::Worker::new(
            router::<_, _, NoObserver, 4096>(),
            Applications::<_, _, NoObserver>::new(piv, pgp),
        )
    });
    WORKER_PTR.store(worker, Ordering::Release);


}

static ENTERED: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "composite-apdu-gateway-link-fixture")]
static APDU_SHARED: manekey::boundary::apdu_mailbox::Shared<
    { trusted_boundary::APDU_REQUEST_MAX as usize },
    { trusted_boundary::APDU_RESPONSE_MAX as usize },
> = manekey::boundary::apdu_mailbox::Shared::new();
#[cfg(feature = "composite-apdu-gateway-link-fixture")]
type ApduFrontend = manekey::boundary::apdu_mailbox::Frontend<
    'static,
    { trusted_boundary::APDU_REQUEST_MAX as usize },
    { trusted_boundary::APDU_RESPONSE_MAX as usize },
>;
#[cfg(feature = "composite-apdu-gateway-link-fixture")]
static APDU_FRONTEND: StaticCell<ApduFrontend> = StaticCell::new();
#[cfg(feature = "composite-apdu-gateway-link-fixture")]
static mut APDU_BACKEND: *mut ApduFrontend = core::ptr::null_mut();






















































core::arch::global_asm!(
    r#"
    .syntax unified
    .thumb
    .fpu fpv5-sp-d16
    .section .nsc,"ax",%progbits
    .balign 32
    .global stm32_product_gateway
    .type stm32_product_gateway,%function
    .thumb_func
stm32_product_gateway:
    sg
    b.w stm32_product_gateway_secure
    .balign 32, 0
    .section .text.stm32_product_gateway_secure,"ax",%progbits
    .thumb_func
stm32_product_gateway_secure:
    push {{r4, lr}}
    vmrs r4, fpscr
    vpush {{s0-s31}}
    bl stm32_product_dispatch
    vpop {{s0-s31}}
    vmsr fpscr, r4
    pop {{r4, lr}}
    movs r1, #0
    movs r2, #0
    movs r3, #0
    movs r12, #0
    msr APSR_nzcvq, r1
    bxns lr
"#
);


#[cfg(feature = "composite-apdu-gateway-link-fixture")]
core::arch::global_asm!(
    r#"
    .syntax unified
    .thumb
    .section .nsc,"ax",%progbits
    .balign 32
    .global stm32_product_apdu_gateway
    .type stm32_product_apdu_gateway,%function
    .thumb_func
stm32_product_apdu_gateway:
    sg
    b.w stm32_product_apdu_gateway_secure
    .balign 32, 0
    .section .text.stm32_product_apdu_gateway_secure,"ax",%progbits
    .thumb_func
stm32_product_apdu_gateway_secure:
    push {{r4, lr}}
    vmrs r4, fpscr
    vpush {{s0-s31}}
    bl stm32_product_apdu_dispatch
    vpop {{s0-s31}}
    vmsr fpscr, r4
    pop {{r4, lr}}
    movs r1, #0
    movs r2, #0
    movs r3, #0
    movs r12, #0
    msr APSR_nzcvq, r1
    bxns lr
"#
);

#[cfg(feature = "composite-apdu-gateway-link-fixture")]
#[unsafe(no_mangle)]
unsafe extern "C" fn stm32_product_apdu_dispatch(pointer: u32) -> u32 {
    if ENTERED
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {


        return manekey::security::trusted_call_error_status(
            manekey::security::TrustedCallError::InvalidDescriptor,
        );
    }
    let backend = unsafe { APDU_BACKEND };
    let status = if backend.is_null() {
        manekey::security::trusted_call_error_status(
            manekey::security::TrustedCallError::InvalidDescriptor,
        )
    } else {
        match unsafe {
            manekey::boundary::arm_trustzone::read_apdu_call_in(trustzone::SHARED, pointer)
        } {
            Err(error) => manekey::security::trusted_call_error_status(error),
            Ok(call)
                if call.descriptor.status == trusted_boundary::operation::APDU_SUBMIT
                    && (setup_active()
                        || worker_unavailable()
                        || unsafe { BACKEND }.is_null()
                        || unsafe { (&*BACKEND).is_busy() }) =>
            unsafe { reject_busy(pointer) },
            Ok(call) => unsafe {



                let handler = &mut *backend;
                manekey::boundary::arm_trustzone::dispatch_validated_apdu_call(
                    pointer,
                    call.descriptor,
                    handler,
                    &mut (),
                )
            },
        }
    };

















    ENTERED.store(false, Ordering::Release);
    status
}

#[cfg(feature = "composite-apdu-gateway-link-fixture")]
unsafe fn reject_busy(pointer: u32) -> u32 {
    let descriptor = pointer as *mut trusted_boundary::TrustedCallDescriptor;
    unsafe {
        core::ptr::addr_of_mut!((*descriptor).response_len).write_volatile(0);
        core::ptr::addr_of_mut!((*descriptor).status)
            .write_volatile(trusted_boundary::status::BUSY);
    }
    trusted_boundary::status::BUSY
}

#[cfg(feature = "composite-apdu-gateway-link-fixture")]
fn apdu_clock() -> u32 {
    manekey::authorization::AuthorizationClock::now_ms(&SecureClock::new()) as u32
}

#[cfg(feature = "composite-worker-link-fixture")]
fn pgp_entropy_live() -> bool {
    APDU_SHARED.request_is_live(apdu_clock())
}

#[cfg(feature = "composite-apdu-gateway-link-fixture")]
fn apdu_timeout(request: &[u8]) -> Option<u32> {
    manekey::openpgp::is_key_generation_apdu(request).then_some(900_000)
}

#[cfg(feature = "composite-management-gateway-link-fixture")]
#[unsafe(no_mangle)]
unsafe extern "C" fn stm32_product_management_dispatch(pointer: u32) -> u32 {
    let descriptor = match unsafe {
        manekey::boundary::arm_trustzone::read_trusted_call_in(trustzone::SHARED, pointer)
    } {
        Err(error) => return manekey::security::trusted_call_error_status(error),
        Ok(call) if call.descriptor.status == trusted_boundary::operation::COMPOSITE_MANAGEMENT => {
            call.descriptor
        }
        Ok(_) => return trusted_boundary::status::INVALID_OPERATION,
    };
    let mut request = zeroize::Zeroizing::new([0u8; 259]);
    for (i, byte) in request[..descriptor.request_len as usize]
        .iter_mut()
        .enumerate()
    {
        *byte = unsafe { core::ptr::read_volatile((descriptor.request_ptr as *const u8).add(i)) };
    }
    let input = &request[..descriptor.request_len as usize];
    let cancel = input == [1];
    if !cancel
        && ENTERED
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
    {
        return trusted_boundary::status::BUSY;
    }
    let mut response = [0u8; 2];
    let valid_operation = !matches!(input, [0, 2, 1 | 2, ..]);
    let status = if valid_operation && SETUP_QUEUE.exchange(input, &mut response) {
        for (i, byte) in response.iter().enumerate() {
            unsafe {
                core::ptr::write_volatile((descriptor.response_ptr as *mut u8).add(i), *byte)
            };
        }
        trusted_boundary::status::OK
    } else {
        trusted_boundary::status::INVALID_REQUEST
    };
    let out = pointer as *mut trusted_boundary::TrustedCallDescriptor;
    unsafe {
        core::ptr::addr_of_mut!((*out).response_len).write_volatile(
            if status == trusted_boundary::status::OK {
                2
            } else {
                0
            },
        );
        core::ptr::addr_of_mut!((*out).status).write_volatile(status);
    }
    if !cancel {
        ENTERED.store(false, Ordering::Release);
    }
    status
}

#[cfg(feature = "composite-apdu-gateway-link-fixture")]
fn worker_unavailable() -> bool {
    #[cfg(feature = "composite-worker-runtime-candidate")]
    {
        WORKER_PTR.load(Ordering::Acquire).is_null()
    }
    #[cfg(not(feature = "composite-worker-runtime-candidate"))]
    {
        false
    }
}

#[cfg(feature = "composite-management-owner-candidate")]
fn setup_tick() -> bool {
    use manekey::{
        authorization::{
            AuthorizationSession, Operation, RequestScope, VerificationFlow, VerificationProvider,
            VerificationStatus, request_queue::Status,
        },
        frontend::apdu::ApduHandler,
        presence::{PresenceCondition, PresenceStatus, UserPresence},
    };
    struct Approved;
    impl VerificationProvider for Approved {
        fn begin(&mut self, _: RequestScope) -> VerificationStatus {
            VerificationStatus::Verified
        }
        fn poll(&mut self) -> VerificationStatus {
            VerificationStatus::Verified
        }
        fn cancel(&mut self) {}
    }
    if SETUP_TICK_ENTERED
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return true;
    }
    struct TickLease;
    impl Drop for TickLease {
        fn drop(&mut self) {
            SETUP_TICK_ENTERED.store(false, Ordering::Release);
        }
    }
    let _tick = TickLease;
    let pointer = unsafe { SETUP_STATE_PTR };
    if pointer.is_null() {
        return false;
    }
    let state = unsafe { &mut *pointer };
    if state.request.is_none() {
        if !SETUP_QUEUE.has_queued() {
            return false;
        }
        if ENTERED
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return false;
        }
        let fido = unsafe { BACKEND };
        let apdu = unsafe { APDU_BACKEND };
        let available = !fido.is_null()
            && !apdu.is_null()
            && !unsafe { (&*fido).is_busy() }
            && !unsafe { (&*apdu).owns_pending(&()) }
            && WORKER_ENTERED
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok();
        if !available {
            ENTERED.store(false, Ordering::Release);
            return false;
        }

        if !state.closed {
            let now = manekey::authorization::AuthorizationClock::now_ms(&SecureClock::new());
            if !state.released.poll(now, state.presence.is_present()) {
                WORKER_ENTERED.store(false, Ordering::Release);
                ENTERED.store(false, Ordering::Release);
                return false;
            }
        }
        let request = SETUP_QUEUE.take();
        if request.is_none() {
            WORKER_ENTERED.store(false, Ordering::Release);
            ENTERED.store(false, Ordering::Release);
            return false;
        }
        SETUP_ACTIVE.store(true, Ordering::Release);
        ENTERED.store(false, Ordering::Release);
        let request = request.unwrap();
        if state.closed || !state.presence.begin_confirmation(PresenceCondition::Touch) {
            SETUP_QUEUE.complete(request.owner, request.ticket, Status::Denied);
            SETUP_ACTIVE.store(false, Ordering::Release);
            WORKER_ENTERED.store(false, Ordering::Release);
            return true;
        }
        manekey_stm32u575::secure_hal::led_on();
        state.released.reset();
        state.request = Some(request);
    }
    let request = state.request.as_ref().unwrap();
    let presence = if SETUP_QUEUE.is_live(request.owner, request.ticket) {
        state.presence.poll()
    } else {
        PresenceStatus::TimedOut
    };
    if presence == PresenceStatus::Pending {
        return true;
    }
    state.presence.cancel();
    manekey_stm32u575::secure_hal::led_off();
    let request = state.request.take().unwrap();
    let mut status = Status::Denied;
    if presence == PresenceStatus::Confirmed && SETUP_QUEUE.is_live(request.owner, request.ticket) {
        let session = AuthorizationSession::new(request.owner, 1);
        if let Ok(scope) = session.begin(Operation::Write, None) {
            let now = manekey::authorization::AuthorizationClock::now_ms(&SecureClock::new());
            let mut flow = VerificationFlow::new(Approved);
            if let Ok(Some(grant)) = flow
                .begin(scope, now, 1000)
                .and_then(|_| flow.poll(scope, now))
            {
                status = match link_setup_fixture(&SETUP_QUEUE, &request, &session, grant, now) {
                    Ok(true) => {
                        if WORKER_PTR.load(Ordering::Acquire).is_null() {
                            initialize_worker();
                        }
                        Status::Success
                    }
                    Ok(false) => Status::Denied,
                    Err(_) => {
                        state.closed = true;
                        Status::Failed
                    }
                };
            }
        }
        session.finish();
    }
    SETUP_QUEUE.complete(request.owner, request.ticket, status);
    SETUP_ACTIVE.store(false, Ordering::Release);
    WORKER_ENTERED.store(false, Ordering::Release);
    true
}

#[cfg(feature = "composite-worker-runtime-candidate")]
core::arch::global_asm!(
    r#"
    .syntax unified
    .thumb
    .section .nsc,"ax",%progbits
    .balign 32
    .global stm32_product_worker_gateway
    .type stm32_product_worker_gateway,%function
    .thumb_func
stm32_product_worker_gateway:
    sg
    b.w stm32_product_worker_gateway_secure
    .balign 32, 0
    .section .text.stm32_product_worker_gateway_secure,"ax",%progbits
    .thumb_func
stm32_product_worker_gateway_secure:
    push {{r4, lr}}
    vmrs r4, fpscr
    vpush {{s0-s31}}
    bl stm32_product_worker_dispatch
    vpop {{s0-s31}}
    vmsr fpscr, r4
    pop {{r4, lr}}
    movs r1, #0
    movs r2, #0
    movs r3, #0
    movs r12, #0
    msr APSR_nzcvq, r1
    bxns lr
"#
);

#[cfg(feature = "composite-management-gateway-link-fixture")]
core::arch::global_asm!(
    r#"
    .syntax unified
    .thumb
    .section .nsc,"ax",%progbits
    .balign 32
    .global stm32_product_management_gateway
    .type stm32_product_management_gateway,%function
    .thumb_func
stm32_product_management_gateway:
    sg
    b.w stm32_product_management_gateway_secure
    .balign 32, 0
    .section .text.stm32_product_management_gateway_secure,"ax",%progbits
    .thumb_func
stm32_product_management_gateway_secure:
    push {{r4, lr}}
    vmrs r4, fpscr
    vpush {{s0-s31}}
    bl stm32_product_management_dispatch
    vpop {{s0-s31}}
    vmsr fpscr, r4
    pop {{r4, lr}}
    movs r1, #0
    movs r2, #0
    movs r3, #0
    movs r12, #0
    msr APSR_nzcvq, r1
    bxns lr
"#
);

#[cfg(feature = "composite-worker-runtime-candidate")]
#[unsafe(no_mangle)]
unsafe extern "C" fn stm32_product_worker_dispatch() -> u32 {
    #[cfg(feature = "composite-management-owner-candidate")]
    if setup_tick() {
        return trusted_boundary::status::OK;
    }
    if WORKER_ENTERED
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return trusted_boundary::status::BUSY;
    }
    let worker = WORKER_PTR.load(Ordering::Acquire);
    let status = if worker.is_null() {


        match APDU_SHARED.acknowledge_reset_without_worker() {
            Ok(_) => trusted_boundary::status::OK,
            Err(_) => trusted_boundary::status::INVALID_OPERATION,
        }
    } else {
        match unsafe { (&mut *worker).pump(&APDU_SHARED, apdu_clock) } {
            Ok(_) => trusted_boundary::status::OK,
            Err(_) => trusted_boundary::status::INVALID_OPERATION,
        }
    };
    WORKER_ENTERED.store(false, Ordering::Release);
    status
}

#[unsafe(no_mangle)]
/// Secure gateway dispatch with reentry rejection.
///
/// # Safety
/// Invoke through the matching gateway ABI after Secure initialization; preserve private backend ownership and validated shared memory.
unsafe extern "C" fn stm32_product_dispatch(pointer: u32) -> u32 {
    if ENTERED
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return manekey::security::trusted_call_error_status(
            manekey::security::TrustedCallError::InvalidDescriptor,
        );
    }
    let backend = unsafe { BACKEND };
    let status = if backend.is_null() {
        manekey::security::trusted_call_error_status(
            manekey::security::TrustedCallError::InvalidDescriptor,
        )
    } else {
        #[cfg(feature = "composite-apdu-gateway-link-fixture")]
        {
            use manekey::frontend::apdu::ApduHandler;
            match unsafe {
                manekey::boundary::arm_trustzone::read_trusted_call_in(trustzone::SHARED, pointer)
            } {
                Err(error) => manekey::security::trusted_call_error_status(error),
                Ok(call)
                    if matches!(
                        call.descriptor.status,
                        trusted_boundary::operation::SUBMIT_CBOR
                            | trusted_boundary::operation::SUBMIT_U2F
                    ) && (setup_active()
                        || unsafe { APDU_BACKEND }.is_null()
                        || unsafe { (&*APDU_BACKEND).owns_pending(&()) }) =>
                unsafe { reject_busy(pointer) },
                Ok(call) => unsafe {
                    manekey::security::dispatch_validated_trusted_call(
                        pointer,
                        call.descriptor,
                        &mut *backend,
                    )
                },
            }
        }
        #[cfg(not(feature = "composite-apdu-gateway-link-fixture"))]
        unsafe {
            manekey::boundary::arm_trustzone::dispatch_trusted_call_in(
                trustzone::SHARED,
                pointer,
                &mut *backend,
            )
        }
    };
    ENTERED.store(false, Ordering::Release);
    status
}

#[cortex_m_rt::entry]
/// Secure product owner; requires preconfigured recoverable option-byte/layout state and a matching NS image.
fn main() -> ! {
    #[cfg(feature = "trustzone-usb")]
    core::hint::black_box(&U575_SECURE_USB_SETUP_PRESENT);
    #[cfg(feature = "composite-media-link-fixture")]
    {

        unsafe {
            FIXTURE_HEAP.init(
                core::ptr::addr_of_mut!(FIXTURE_HEAP_STORAGE) as usize,
                112 * 1024,
            );
        }
        core::hint::black_box(
            link_media_fixture as fn() -> Result<(), manekey::application::ObjectError>,
        );
        #[cfg(feature = "composite-worker-link-fixture")]
        core::hint::black_box(
            link_worker_fixture as fn() -> Result<FixtureWorker, manekey::application::ObjectError>,
        );
        #[cfg(feature = "composite-worker-link-fixture")]
        core::hint::black_box(
            link_worker_pump_fixture
                as fn(&mut FixtureWorker) -> Result<bool, manekey::boundary::mailbox::MailboxError>,
        );
        #[cfg(feature = "composite-setup-link-fixture")]
        core::hint::black_box(
            link_setup_fixture
                as fn(
                    &manekey_platform_support::composite_maintenance::Shared,
                    &manekey_platform_support::composite_maintenance::NativeRequest,
                    &manekey::authorization::AuthorizationSession,
                    manekey::authorization::AuthorizationGrant,
                    u64,
                ) -> Result<bool, manekey::application::ObjectError>,
        );
        #[cfg(all(
            feature = "composite-setup-link-fixture",
            feature = "composite-worker-runtime-candidate"
        ))]
        core::hint::black_box(
            link_guarded_setup_fixture
                as fn(
                    &manekey_platform_support::composite_maintenance::Shared,
                    &manekey_platform_support::composite_maintenance::NativeRequest,
                    &manekey::authorization::AuthorizationSession,
                    manekey::authorization::AuthorizationGrant,
                    u64,
                ) -> Result<bool, manekey::application::ObjectError>,
        );
        #[cfg(feature = "composite-media-rsa-link-fixture")]
        core::hint::black_box(
            link_rsa_fixture
                as fn(
                    &mut manekey_mbedtls_rsa::MbedRsa<SecureEntropy>,
                    &mut SecureEntropy,
                    &[u8],
                    &[u8],
                    &mut [u8],
                ),
        );
    }


    unsafe extern "C" {
        static _stack_end: u8;
    }
    let limit = (core::ptr::addr_of!(_stack_end) as u32 + 7) & !7;
    unsafe {
        core::arch::asm!("msr MSPLIM, {limit}", limit = in(reg) limit,
                         options(nostack, preserves_flags));
    }
    let mut core = cortex_m::Peripherals::take().unwrap();
    core.SCB
        .enable(cortex_m::peripheral::scb::Exception::SecureFault);
    unsafe {
        trustzone::configure_memory(&mut core.SAU);
        trustzone::configure_uart_runtime();
        manekey_stm32u575::secure_hal::initialize();
    }


    initialize_fido();
    #[cfg(feature = "composite-apdu-gateway-link-fixture")]
    unsafe {
        APDU_BACKEND = APDU_FRONTEND.init(
            ApduFrontend::new(&APDU_SHARED, apdu_clock, 300_000)
                .unwrap()
                .with_timeout_selector(apdu_timeout),
        );
    }
    #[cfg(feature = "composite-worker-runtime-candidate")]
    unsafe {
        initialize_worker();
        let irq = embassy_stm32::pac::Interrupt::TIM7 as u32;
        let itns = (0xe000_e380u32 + 4 * (irq / 32)) as *mut u32;
        core::ptr::write_volatile(itns, core::ptr::read_volatile(itns) | (1 << (irq % 32)));
    }
    #[cfg(feature = "composite-management-owner-candidate")]
    unsafe {
        SETUP_STATE_PTR = SETUP_STATE.init(SetupState {
            request: None,
            presence: manekey_stm32u575::secure_hal::physical_presence(),
            released: manekey::presence::StableRelease::new(30),
            closed: false,
        });
    }


    unsafe { trustzone::handoff(core) }
}

#[cortex_m_rt::exception]
fn SecureFault() {


    fail(0x5346_4155)
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    fail(0xdead)
}
fn fail(_stage: u32) -> ! {


    loop {
        cortex_m::asm::wfi();
    }
}
