
#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, Ordering};
use cortex_m_rt::entry;
use manekey::{
    application::{ApplicationId, ObjectError},
    authorization::{
        AuthorizationClock, AuthorizationSession, Operation, RequestScope, VerificationFlow,
        VerificationProvider, VerificationStatus,
    },
    crypto_service::{entropy::SharedDrbg, rsa::NoRsa},
};
use manekey_nrf52832::{
    board,
    entropy::Rng,
    managed,
    media::{self, Nvmc, composite_card_layouts},
};
use manekey_platform_support::{
    composite_maintenance::{NativeRequest, Shared},
    composite_setup_serial::SetupSerial,
    composite_setup_worker::SetupWorker,
    object_media::{
        applications,
        binding::Binding,
        paired_maintenance::{self, OpenPgpProfile},
    },
};
use static_cell::StaticCell;

#[cfg(not(any(
    any()                           ,
    any()                                    ,
    feature = "composite-setup-candidate"
)))]
compile_error!("select a composite setup mode");




#[global_allocator]
static ALLOCATOR: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
static mut HEAP: [u8; 24 * 1024] = [0; 24 * 1024];
static ENTROPY: StaticCell<SharedDrbg<Rng>> = StaticCell::new();
static QUEUE: Shared = Shared::new();
#[unsafe(no_mangle)]
static HY0020_SETUP_STAGE: AtomicU32 = AtomicU32::new(0);

struct Clock;
impl AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        manekey::ctaphid::pin_uv_auth::PinUvAuthTokenClock::now_ms(&managed::Clock)
    }
}
struct Approved;
impl VerificationProvider for Approved {
    fn begin(&mut self, _: RequestScope) -> VerificationStatus {
        VerificationStatus::Verified
    }
    fn poll(&mut self) -> VerificationStatus {
        VerificationStatus::Denied
    }
    fn cancel(&mut self) {}
}

#[inline(never)]
fn initialize(request: &NativeRequest, rng: &'static SharedDrbg<Rng>) -> Result<(), ObjectError> {
    HY0020_SETUP_STAGE.store(1, Ordering::Relaxed);
    let piv = AuthorizationSession::new(ApplicationId::Piv, 1);
    let pgp = AuthorizationSession::new(ApplicationId::OpenPgp, 1);
    let piv_scope = piv
        .begin(Operation::Write, None)
        .map_err(|_| ObjectError::Denied)?;
    let pgp_scope = pgp
        .begin(Operation::Write, None)
        .map_err(|_| ObjectError::Denied)?;
    let mut piv_flow = VerificationFlow::new(Approved);
    let mut pgp_flow = VerificationFlow::new(Approved);
    let now = Clock.now_ms();
    piv_flow
        .begin(piv_scope, now, 60_000)
        .map_err(|_| ObjectError::Denied)?;
    pgp_flow
        .begin(pgp_scope, now, 60_000)
        .map_err(|_| ObjectError::Denied)?;
    let piv_grant = piv_flow
        .poll(piv_scope, Clock.now_ms())
        .map_err(|_| ObjectError::Denied)?
        .ok_or(ObjectError::Denied)?;
    let pgp_grant = pgp_flow
        .poll(pgp_scope, Clock.now_ms())
        .map_err(|_| ObjectError::Denied)?
        .ok_or(ObjectError::Denied)?;
    let (piv_layout, pgp_layout) = composite_card_layouts();
    let result = paired_maintenance::initialize_pair::<_, _, _, _, _, 4096, 3072, 8192, 6144>(
        &QUEUE,
        request,
        Nvmc,
        Binding::new(piv_layout),
        Binding::new(pgp_layout),
        rng,
        Clock,
        NoRsa,
        NoRsa,
        OpenPgpProfile::EccOnly,
        &piv,
        piv_grant,
        &pgp,
        pgp_grant,
        Clock.now_ms(),
        || {
            HY0020_SETUP_STAGE.store(2, Ordering::Relaxed);
            let mut entropy = rng;
            let mut records = manekey::ctaphid::storage::Storage::new(media::credentials());
            let _ = managed::open_backends(&mut records, &mut entropy);
            HY0020_SETUP_STAGE.store(3, Ordering::Relaxed);
            Ok(())
        },
    );
    HY0020_SETUP_STAGE.store(
        match result {
            Ok(()) => 100,
            Err(ObjectError::Missing) => 201,
            Err(ObjectError::Denied) => 202,
            Err(ObjectError::Expired) => 203,
            Err(ObjectError::Full) => 204,
            Err(ObjectError::BufferTooSmall) => 205,
            Err(ObjectError::Corrupt) => 206,
            Err(ObjectError::Io) => 207,
            Err(ObjectError::Unsupported) => 208,
        },
        Ordering::Relaxed,
    );
    result
}

#[entry]
fn main() -> ! {
    let p = board::initialize();
    unsafe { ALLOCATOR.init((&raw mut HEAP).cast::<u8>() as usize, 24 * 1024) };
    let rng = &*ENTROPY.init(SharedDrbg::new(Rng(p.RNG)).unwrap());
    managed::start_clock(p.TIMER2);
    let (piv, pgp) = composite_card_layouts();
    let mut serial = SetupSerial::new();


    #[cfg(any(
        any()                                    ,
        feature = "composite-setup-candidate"
    ))]
    let presence = manekey_nrf52832::presence::Physical::new();
    let mut worker = SetupWorker::new(presence, !cfg!(feature = "composite-setup-candidate"));
    loop {
        if let Some(byte) = board::read(&p.UART0) {
            if let Some(response) = serial.push(&QUEUE, byte) {
                board::write(&p.UART0, &response);
            }
        }
        worker.poll(
            &QUEUE,
            || {


                let blank = applications::preflight_blank_pair(
                    &Nvmc,
                    Binding::<4096, 3072>::new(piv),
                    Binding::<8192, 6144>::new(pgp),
                )
                .is_ok();


                blank
            },
            |request| initialize(request, rng).is_ok(),
        );
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        cortex_m::asm::wfi();
    }
}
