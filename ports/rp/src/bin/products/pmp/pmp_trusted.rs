#[cfg(feature = "riscv-pmp-trusted-trng")]
use manekey::ctaphid::entropy::HmacDrbgEntropy;





#[cfg(all(
    not(feature = "riscv-pmp-trusted-trng"),
    not(any()                                    )
))]
compile_error!("PMP products require real TRNG; deterministic entropy is diagnostic-only");















#[cfg(not(feature = "riscv-pmp-trusted-pin-uv"))]
use manekey::ctaphid::pin_uv_auth::UnconfiguredPinUvAuth;
#[cfg(feature = "riscv-pmp-trusted-pin-uv")]
use manekey::ctaphid::pin_uv_auth::{JournaledPinUvAuthStorage, StoredPinUvAuthProvider};
#[cfg(not(feature = "riscv-pmp-trusted-flash-storage"))]
use manekey::ctaphid::storage::StubStorage;
use manekey::ctaphid::{
    storage::Storage, trusted::TrustedDispatcher, user_verification::UnavailableUserVerification,
};
#[cfg(all(
    not(any()                                   ),
    any(
        feature = "up-always-present",
        all(
            not(feature = "riscv-pmp-trusted-gpio15-presence"),
            not(feature = "riscv-pmp-trusted-bootsel-presence")
        )
    )
))]
use manekey::presence::AlwaysPresent;
#[cfg(not(feature = "riscv-pmp-ble-monitor-frontend-io"))]
use manekey::presence::NoPresenceObserver;


#[cfg(feature = "riscv-pmp-board-ui-experimental")]
use manekey::user_interface::UiPresenceObserver;
#[cfg(feature = "riscv-pmp-ble-monitor-bond-storage")]
use manekey_rp::platform::rp::storage::RiscvBleBondFlashStorage;
#[cfg(feature = "riscv-pmp-trusted-flash-storage")]
use manekey_rp::platform::rp::storage::RiscvFlashStorage;
#[cfg(feature = "riscv-pmp-trusted-pin-uv")]
use manekey_rp::platform::rp::storage::RiscvPinUvAuthFlashStorage;
#[cfg(all(
    feature = "riscv-pmp-trusted-bootsel-presence",
    any(not(feature = "up-always-present"), any()                                                  )
))]
use manekey_rp::platform::rp::user_interface::RiscvPmpBootselPresence;
#[cfg(feature = "riscv-pmp-board-ui-experimental")]
use manekey_rp::platform::rp::user_interface::RiscvSioGpio25Led;
#[cfg(feature = "riscv-pmp-trusted-trng")]
use manekey_rp::platform::rp2350::entropy::{RiscvTrng, riscv_entropy_error};
#[cfg(all(
    feature = "riscv-pmp-trusted-gpio15-presence",
    not(feature = "up-always-present")
))]
use manekey_rp::platform::rp2350::riscv_dual_core::RawGpio15UserPresence;
#[cfg(feature = "riscv-pmp-trusted-pin-uv")]
use manekey_rp::platform::rp2350::riscv_token_clock::Rp2350RiscvTokenClock;





use static_cell::StaticCell;
use trusted_boundary::status;

#[cfg(all(
    feature = "riscv-pmp-composite-bootstrap",
    any(
        feature = "up-always-present",
        any()                                   ,
        feature = "riscv-pmp-trusted-gpio15-presence",
        not(feature = "riscv-pmp-trusted-bootsel-presence")
    )
))]
compile_error!("PMP bootstrap requires physical BOOTSEL presence");

#[cfg(feature = "riscv-pmp-ble-monitor-bond-storage")]
use manekey::transport::ble::{BLE_BOND_RECORD_LEN, BleBondStore, StoredBleBond};

#[cfg(not(feature = "riscv-pmp-ble-monitor-image"))]
use super::pmp_memory::{__pmp_shared_end, __pmp_shared_start};

type PmpTrustedDispatcher = TrustedDispatcher<
    PmpStorageBackend,
    PmpUserPresence,
    UnavailableUserVerification,
    PmpPinUvAuthProvider,
    PmpPrivateKeyStore,
    PmpEntropy,
    PmpPresenceObserver,
>;
#[cfg(feature = "riscv-pmp-board-ui-experimental")]
type PmpPresenceObserver = UiPresenceObserver<NoPresenceObserver, RiscvSioGpio25Led>;
#[cfg(all(
    not(feature = "riscv-pmp-board-ui-experimental"),
    not(feature = "riscv-pmp-ble-monitor-frontend-io")
))]
type PmpPresenceObserver = NoPresenceObserver;
#[cfg(feature = "riscv-pmp-ble-monitor-frontend-io")]
type PmpPresenceObserver = manekey_rp::platform::rp2350::riscv_ui::PresenceObserver;

#[cfg(all(
    feature = "riscv-pmp-board-ui-experimental",
    feature = "riscv-pmp-ble-monitor-frontend-io"
))]
compile_error!("select GPIO25 UI or split CYW43 UI, not both");

#[cfg(feature = "riscv-pmp-ble-monitor-frontend-io")]
pub(super) fn presence_pending() -> bool {
    manekey_rp::platform::rp2350::riscv_ui::PRESENCE_UI.get()
        == manekey::presence::PresenceUiHint::TouchRequired
}
#[cfg(feature = "riscv-pmp-trusted-flash-storage")]
type PmpStorageBackend = RiscvFlashStorage;
#[cfg(not(feature = "riscv-pmp-trusted-flash-storage"))]
type PmpStorageBackend = StubStorage;
#[cfg(feature = "riscv-pmp-trusted-pin-uv")]
type PmpPinUvAuthProvider = StoredPinUvAuthProvider<
    JournaledPinUvAuthStorage<RiscvPinUvAuthFlashStorage>,
    manekey_rp::platform::rp2350::riscv_crypto::ClientPinCrypto,
    Rp2350RiscvTokenClock,
>;
#[cfg(not(feature = "riscv-pmp-trusted-pin-uv"))]
type PmpPinUvAuthProvider = UnconfiguredPinUvAuth;




















#[cfg(all(
    all(),
    not(feature = "riscv-pmp-composite-owner-common")
))]
type PmpPrivateKeyStore = manekey_rp::platform::rp2350::key_store::Keys<
    manekey_rp::platform::rp::storage::RiscvManagedKeyFlashStorage,
>;
#[cfg(feature = "riscv-pmp-composite-owner-common")]
type PmpPrivateKeyStore = manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore<
    manekey_rp::platform::rp2350::key_store::Keys<
        manekey_rp::platform::rp::storage::RiscvManagedKeyFlashStorage,
    >,
    manekey::ctaphid::ed25519_signature::Ed25519CredentialSignature,
>;
#[cfg(all(
    all(),
    not(all(
        feature = "riscv-pmp-trusted-trng",
        feature = "riscv-pmp-trusted-flash-storage"
    ))
))]
compile_error!("PMP managed keys require real TRNG and trusted Flash storage");


#[cfg(all(
    not(any()                                   ),
    not(feature = "up-always-present"),
    feature = "riscv-pmp-trusted-gpio15-presence"
))]
type PmpUserPresence = RawGpio15UserPresence;
#[cfg(all(
    not(any()                                   ),
    not(feature = "up-always-present"),
    feature = "riscv-pmp-trusted-bootsel-presence"
))]
type PmpUserPresence = RiscvPmpBootselPresence;
#[cfg(all(
    not(any()                                   ),
    any(
        feature = "up-always-present",
        all(
            not(feature = "riscv-pmp-trusted-gpio15-presence"),
            not(feature = "riscv-pmp-trusted-bootsel-presence")
        )
    )
))]
type PmpUserPresence = AlwaysPresent;
#[cfg(all(
    feature = "riscv-pmp-trusted-trng",
    not(feature = "riscv-pmp-composite-owner-common")
))]
type PmpEntropy = HmacDrbgEntropy<RiscvTrng>;
#[cfg(feature = "riscv-pmp-composite-owner-common")]
#[derive(Clone, Copy)]
struct PmpEntropy(&'static core::cell::RefCell<HmacDrbgEntropy<RiscvTrng>>);
#[cfg(feature = "riscv-pmp-composite-owner-common")]
impl manekey::crypto_service::entropy::EntropySource for PmpEntropy {
    fn fill_entropy(
        &mut self,
        output: &mut [u8],
    ) -> Result<(), manekey::crypto_service::entropy::EntropyError> {
        use manekey::crypto_service::entropy::EntropyError;
        match self.0.try_borrow_mut() {
            Ok(mut entropy) => entropy.fill_entropy(output),
            Err(_) => {
                output.fill(0);
                Err(EntropyError::Unavailable)
            }
        }
    }
}
#[cfg(feature = "riscv-pmp-composite-owner-common")]
static PMP_SHARED_ENTROPY: StaticCell<core::cell::RefCell<HmacDrbgEntropy<RiscvTrng>>> =
    StaticCell::new();
#[cfg(feature = "riscv-pmp-composite-owner-common")]
#[global_allocator]
static PMP_HEAP: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
#[cfg(feature = "riscv-pmp-composite-owner-common")]
static mut PMP_HEAP_BYTES: [u8; 96 * 1024] = [0; 96 * 1024];
#[cfg(feature = "riscv-pmp-composite-owner-common")]
type PmpApps = manekey::boundary::direct_apdu::DirectApdu<
    manekey_rp::platform::rp2350::riscv_composite::Router<PmpEntropy>,
    manekey_rp::platform::rp2350::riscv_composite::Applications<PmpEntropy>,
>;
#[cfg(feature = "riscv-pmp-composite-owner-common")]
static PMP_APPS: StaticCell<PmpApps> = StaticCell::new();
#[cfg(feature = "riscv-pmp-composite-owner-common")]
static mut PMP_APPS_PTR: *mut PmpApps = core::ptr::null_mut();
#[cfg(feature = "riscv-pmp-composite-owner-common")]
static mut PMP_APDU_SCRATCH: manekey::boundary::apdu_gateway::PrivateWorkspace =
    manekey::boundary::apdu_gateway::PrivateWorkspace::new();
#[cfg(feature = "riscv-pmp-composite-management-common")]
static PMP_MANAGEMENT: manekey_platform_support::composite_maintenance::Shared =
    manekey_platform_support::composite_maintenance::Shared::new();
#[cfg(feature = "riscv-pmp-composite-management-common")]
struct ManagementButton(RiscvPmpBootselPresence);
#[cfg(feature = "riscv-pmp-composite-management-common")]
impl manekey::user_interface::ButtonInput for ManagementButton {
    fn is_pressed(&mut self) -> bool {
        use manekey::presence::UserPresence;
        self.0.is_present()
    }
}
#[cfg(feature = "riscv-pmp-composite-management-common")]
struct ManagementClock;
#[cfg(feature = "riscv-pmp-composite-management-common")]
impl manekey::user_interface::UiClock for ManagementClock {
    fn now(&mut self) -> u64 {
        use manekey::ctaphid::pin_uv_auth::PinUvAuthTokenClock;
        Rp2350RiscvTokenClock.now_ms()
    }
    fn ticks_per_second(&self) -> Option<u64> {
        Some(1000)
    }
}
#[cfg(feature = "riscv-pmp-composite-management-common")]
struct PendingManagement {
    request: manekey_platform_support::composite_maintenance::NativeRequest,
    presence: manekey::user_interface::TimedButtonPresence<ManagementButton, ManagementClock>,
}
#[cfg(feature = "riscv-pmp-composite-management-common")]
static mut PMP_PENDING_MANAGEMENT: Option<PendingManagement> = None;

#[cfg(feature = "riscv-pmp-composite-management-common")]
fn pmp_management_busy() -> bool {
    PMP_MANAGEMENT.is_busy() || unsafe { (&*core::ptr::addr_of!(PMP_PENDING_MANAGEMENT)).is_some() }
}

#[cfg(feature = "riscv-pmp-composite-management-common")]
fn management_ui_hint(hint: manekey::presence::PresenceUiHint) {
    use manekey::user_interface::UiStatusOutput;
    #[cfg(feature = "riscv-pmp-ble-monitor-frontend-io")]
    (&manekey_rp::platform::rp2350::riscv_ui::PRESENCE_UI).set_ui_hint(hint);
    #[cfg(not(feature = "riscv-pmp-ble-monitor-frontend-io"))]
    RiscvSioGpio25Led::new().set_ui_hint(hint);
}

#[cfg(feature = "riscv-pmp-ble-monitor-3ap-link-experiment")]
type SplitBootstrap = manekey::application::physical_bootstrap::PhysicalBootstrap<
    rp235x_hal::pac::TRNG,
    manekey::ctaphid::managed_key_open::SetupState,
    manekey::user_interface::TimedButtonPresence<ManagementButton, ManagementClock>,
>;

#[cfg(feature = "riscv-pmp-ble-monitor-3ap-link-experiment")]
static mut SPLIT_BOOTSTRAP: Option<SplitBootstrap> = None;


#[cfg(feature = "riscv-pmp-ble-monitor-3ap-link-experiment")]
pub(super) fn prepare_split_bootstrap(
    trng: rp235x_hal::pac::TRNG,
) -> Result<Option<rp235x_hal::pac::TRNG>, u32> {
    use manekey_rp::platform::rp2350::{riscv_composite, riscv_object_media};
    let flash = unsafe { riscv_object_media::single_hart() }.map_err(|_| 0xffff_fff8_u32)?;
    match riscv_composite::check_blank_setup(&flash) {
        Ok(expected) => {
            let presence = manekey::user_interface::TimedButtonPresence::new(
                ManagementButton(RiscvPmpBootselPresence::new()),
                ManagementClock,
                manekey::presence::TimedPresenceConfig::low_active_button("bootsel", 30, 120_000),
            );

            unsafe {
                *core::ptr::addr_of_mut!(SPLIT_BOOTSTRAP) =
                    Some(SplitBootstrap::new(trng, expected, presence));
            }
            Ok(None)
        }
        Err(_) => Ok(Some(trng)),
    }
}


#[cfg(feature = "riscv-pmp-ble-monitor-3ap-link-experiment")]
pub(super) fn poll_split_bootstrap() -> u32 {
    use manekey::application::physical_bootstrap::BootstrapStatus;
    use manekey::presence::PresenceUiHint;
    use manekey_rp::platform::rp2350::{riscv_composite, riscv_object_media};
    let pending = unsafe { &mut *core::ptr::addr_of_mut!(SPLIT_BOOTSTRAP) };
    let Some(active) = pending.as_mut() else {
        return if unsafe { PMP_TRUSTED_DISPATCHER_PTR.is_null() } {
            status::INVALID_OPERATION
        } else {
            status::OK
        };
    };
    match active.poll(
        |expected| unsafe { riscv_object_media::single_hart() }
            .ok()
            .is_some_and(|flash| riscv_composite::check_blank_setup(&flash) == Ok(*expected)),
        |trng, expected| {


            init_pmp_trusted_dispatcher(trng, Some(expected)).is_ok()
        },
        |waiting| management_ui_hint(if waiting { PresenceUiHint::TouchRequired } else { PresenceUiHint::Idle }),
    ) {
        BootstrapStatus::Waiting => status::BUSY,
        BootstrapStatus::Ready => status::OK,
        BootstrapStatus::Failed => status::INVALID_OPERATION,
    }
}

#[cfg(feature = "riscv-pmp-composite-management-common")]
fn pump_pmp_management() {
    use manekey::{
        application::ObjectError,
        authorization::{
            AuthorizationSession, Operation, RequestScope, VerificationFlow, VerificationProvider,
            VerificationStatus, request_queue::Status,
        },
        ctaphid::pin_uv_auth::PinUvAuthTokenClock,
        frontend::apdu::ApduHandler,
        presence::{
            PresenceCondition, PresenceStatus, PresenceUiHint, TimedPresenceConfig, UserPresence,
        },
        user_interface::TimedButtonPresence,
    };
    use manekey_platform_support::composite_maintenance::Command;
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

    let pending = unsafe { &mut *core::ptr::addr_of_mut!(PMP_PENDING_MANAGEMENT) };
    if pending.is_none() {
        if let Some(request) = PMP_MANAGEMENT.take() {
            let fido_busy =
                unsafe { PMP_TRUSTED_DISPATCHER_PTR.as_ref() }.is_none_or(|fido| fido.is_busy());
            let apdu_busy =
                unsafe { PMP_APPS_PTR.as_ref() }.is_none_or(|apps| apps.owns_pending(&()));
            if fido_busy || apdu_busy {
                PMP_MANAGEMENT.complete(request.owner, request.ticket, Status::Denied);
            } else {
                let condition = if matches!(request.command, Command::Reset) {
                    PresenceCondition::HoldMillis(5000)
                } else {
                    PresenceCondition::Touch
                };
                let mut presence = TimedButtonPresence::new(
                    ManagementButton(RiscvPmpBootselPresence::new()),
                    ManagementClock,
                    TimedPresenceConfig::low_active_button("bootsel", 30, 60_000),
                );
                if presence.begin_confirmation(condition) {
                    management_ui_hint(PresenceUiHint::TouchRequired);
                    *pending = Some(PendingManagement { request, presence });
                } else {
                    PMP_MANAGEMENT.complete(request.owner, request.ticket, Status::Denied);
                }
            }
        }
    }
    let Some(active) = pending.as_mut() else {
        return;
    };
    let result = if !PMP_MANAGEMENT.is_live(active.request.owner, active.request.ticket) {
        Some(Status::Denied)
    } else {
        match active.presence.poll() {
            PresenceStatus::Pending => None,
            PresenceStatus::TimedOut => Some(Status::Denied),
            PresenceStatus::Confirmed => {
                let now = Rp2350RiscvTokenClock.now_ms();
                let result = PMP_MANAGEMENT.commit_if_live(
                    active.request.owner,
                    active.request.ticket,
                    || {
                        let apps = unsafe { PMP_APPS_PTR.as_mut() }.ok_or(ObjectError::Denied)?;
                        apps.with_idle_context(|context| {
                            let session = AuthorizationSession::new(active.request.owner, 1);
                            let operation = if matches!(active.request.command, Command::Reset) {
                                Operation::Reset
                            } else {
                                Operation::Write
                            };
                            let scope = session
                                .begin(operation, None)
                                .map_err(|_| ObjectError::Denied)?;
                            let mut flow = VerificationFlow::new(Approved);
                            flow.begin(scope, now, 1000)
                                .map_err(|_| ObjectError::Denied)?;
                            let grant = flow
                                .poll(scope, now)
                                .map_err(|_| ObjectError::Denied)?
                                .ok_or(ObjectError::Denied)?;
                            manekey_platform_support::composite::native::execute(
                                context,
                                &active.request,
                                &session,
                                grant,
                                now,
                            )
                        })
                        .ok_or(ObjectError::Denied)?
                    },
                );
                Some(match result {
                    Some(Ok(())) => Status::Success,
                    None | Some(Err(ObjectError::Denied)) => Status::Denied,
                    Some(Err(_)) => Status::Failed,
                })
            }
        }
    };
    if let Some(result) = result {
        active.presence.cancel();
        management_ui_hint(PresenceUiHint::Idle);
        PMP_MANAGEMENT.complete(active.request.owner, active.request.ticket, result);
        *pending = None;
    }
}






static PMP_TRUSTED_DISPATCHER: StaticCell<PmpTrustedDispatcher> = StaticCell::new();
static mut PMP_TRUSTED_DISPATCHER_PTR: *mut PmpTrustedDispatcher = core::ptr::null_mut();

#[inline(never)]
/// Initialize once in M-mode with exclusive TRNG/SHA/Flash and reserved journals before accepting user calls.
/// Managed keys require real entropy; non-TRNG fallback is diagnostic-only, while fixed-ID keys are insecure legacy options.
pub(super) fn init_pmp_trusted_dispatcher(
    #[cfg(feature = "riscv-pmp-trusted-trng")] trng: rp235x_hal::pac::TRNG,
    #[cfg(feature = "riscv-pmp-ble-monitor-3ap-link-experiment")]
    confirmed_setup: Option<manekey::ctaphid::managed_key_open::SetupState>,
) -> Result<(), u32> {
    #[cfg(feature = "riscv-pmp-trusted-trng")]
    #[allow(unused_mut)]
    let mut entropy =
        HmacDrbgEntropy::new(RiscvTrng::new(trng)).map_err(|_| riscv_entropy_error())?;
    #[cfg(feature = "riscv-pmp-composite-owner-common")]
    let mut entropy = {
        unsafe { PMP_HEAP.init(core::ptr::addr_of_mut!(PMP_HEAP_BYTES) as usize, 96 * 1024) };
        PmpEntropy(PMP_SHARED_ENTROPY.init(core::cell::RefCell::new(entropy)))
    };





    #[allow(unused_mut)]
    let mut records = pmp_storage();
    #[cfg(any(feature = "riscv-pmp-composite-bootstrap", feature = "riscv-pmp-ble-monitor-3ap-link-experiment"))]
    let mut fido_setup = false;
    #[cfg(feature = "riscv-pmp-composite-owner-common")]
    {
        use manekey_rp::platform::rp2350::{riscv_composite, riscv_object_media};
        let flash = unsafe { riscv_object_media::single_hart() }.map_err(|_| 0xffff_fff8_u32)?;
        #[cfg(not(any(feature = "riscv-pmp-composite-bootstrap", feature = "riscv-pmp-ble-monitor-3ap-link-experiment")))]
        let setup = false;
        #[cfg(feature = "riscv-pmp-ble-monitor-3ap-link-experiment")]
        let setup = if let Some(expected) = confirmed_setup {
            if riscv_composite::check_blank_setup(&flash) != Ok(expected) {
                return Err(0xffff_fff6);
            }
            fido_setup = expected == manekey::ctaphid::managed_key_open::SetupState::Blank;
            true
        } else {
            false
        };
        #[cfg(feature = "riscv-pmp-composite-bootstrap")]
        let setup = match riscv_composite::check_blank_setup(&flash) {
            Ok(state) => {
                use manekey::presence::{PresenceStatus, PresenceUiHint, UserPresence};
                use manekey::user_interface::UiStatusOutput;
                let mut presence = pmp_user_presence();
                let mut led = RiscvSioGpio25Led::new();
                presence.begin_wait();
                led.set_ui_hint(PresenceUiHint::TouchRequired);
                let result = loop {
                    match presence.poll() {
                        PresenceStatus::Confirmed => break true,
                        PresenceStatus::Pending => {}
                        _ => break false,
                    }
                };
                presence.cancel();
                led.set_ui_hint(PresenceUiHint::Idle);
                if !result || riscv_composite::check_blank_setup(&flash) != Ok(state) {
                    return Err(0xffff_fff6);
                }
                fido_setup = state == manekey::ctaphid::managed_key_open::SetupState::Blank;
                true
            }
            Err(_) => false,
        };
        let apps =
            riscv_composite::open(flash, entropy, setup, || true).map_err(|_| 0xffff_fff7_u32)?;
        let owner = PMP_APPS.init(PmpApps::new(riscv_composite::router(), apps));
        unsafe {
            PMP_APPS_PTR = owner;
        }
    }
    #[cfg(all())]

    let keys = unsafe {
        manekey_rp::platform::rp2350::key_store::open_with_setup(
            manekey_rp::platform::rp::storage::RiscvManagedKeyFlashStorage,
            &mut records,
            &mut entropy,
            {
                #[cfg(any(feature = "riscv-pmp-composite-bootstrap", feature = "riscv-pmp-ble-monitor-3ap-link-experiment"))]
                {
                    fido_setup
                }
                #[cfg(not(any(feature = "riscv-pmp-composite-bootstrap", feature = "riscv-pmp-ble-monitor-3ap-link-experiment")))]
                {
                    cfg!(any(
                        feature = "riscv-flash-managed-key-setup",
                        feature = "rp2350-flash-managed-key-setup"
                    ))
                }
            },
        )
    }
    .map_err(|_| 0xffff_fff9_u32)?;
    #[cfg(feature = "riscv-pmp-composite-owner-common")]
    let keys = manekey::ctaphid::key_store::AdditionalSignaturePrivateKeyStore::new(
        keys,
        manekey::ctaphid::ed25519_signature::Ed25519CredentialSignature::default(),
    );


    #[cfg(feature = "riscv-pmp-board-ui-experimental")]
    let presence_observer = UiPresenceObserver::new(NoPresenceObserver, RiscvSioGpio25Led::new());
    #[cfg(all(
        not(feature = "riscv-pmp-board-ui-experimental"),
        not(feature = "riscv-pmp-ble-monitor-frontend-io")
    ))]
    let presence_observer = NoPresenceObserver;
    #[cfg(feature = "riscv-pmp-ble-monitor-frontend-io")]
    let presence_observer = manekey_rp::platform::rp2350::riscv_ui::presence_observer();
    #[cfg(feature = "riscv-pmp-ble-monitor-multi-transport-ml-dsa-fips204-experimental")]
    let dispatcher = TrustedDispatcher::new_with_transports_and_presence_observer(
        records,
        pmp_user_presence(),
        UnavailableUserVerification,
        pmp_pin_uv_auth(),
        keys,
        entropy,
        manekey::transport::USB_BLE_TRANSPORTS,
        presence_observer,
    );
    #[cfg(all(
        feature = "riscv-pmp-ble-monitor-image",
        not(feature = "riscv-pmp-ble-monitor-multi-transport-ml-dsa-fips204-experimental")
    ))]
    let dispatcher = TrustedDispatcher::new_with_transports_and_presence_observer(
        records,
        pmp_user_presence(),
        UnavailableUserVerification,
        pmp_pin_uv_auth(),
        keys,
        entropy,
        manekey::transport::BLE_TRANSPORTS,
        presence_observer,
    );
    #[cfg(not(feature = "riscv-pmp-ble-monitor-image"))]
    let dispatcher = TrustedDispatcher::new_with_transports_and_presence_observer(
        records,
        pmp_user_presence(),
        UnavailableUserVerification,
        pmp_pin_uv_auth(),
        keys,
        entropy,
        manekey::transport::USB_TRANSPORTS,
        presence_observer,
    );
    let pmp_trusted_dispatcher = PMP_TRUSTED_DISPATCHER.init(dispatcher);
    unsafe {
        PMP_TRUSTED_DISPATCHER_PTR = pmp_trusted_dispatcher as *mut PmpTrustedDispatcher;
    }
    Ok(())
}

#[cfg(feature = "riscv-pmp-trusted-flash-storage")]
fn pmp_storage() -> Storage<PmpStorageBackend> {
    Storage::new(RiscvFlashStorage::new())
}

#[cfg(feature = "riscv-pmp-trusted-pin-uv")]
fn pmp_pin_uv_auth() -> PmpPinUvAuthProvider {
    StoredPinUvAuthProvider::new_with_crypto_and_clock(
        JournaledPinUvAuthStorage::new(RiscvPinUvAuthFlashStorage::new()),

        unsafe { manekey_rp::platform::rp2350::riscv_crypto::client_pin_crypto() },
        Rp2350RiscvTokenClock,
    )
}

#[cfg(not(feature = "riscv-pmp-trusted-pin-uv"))]
fn pmp_pin_uv_auth() -> PmpPinUvAuthProvider {
    UnconfiguredPinUvAuth::new()
}

#[cfg(not(feature = "riscv-pmp-trusted-flash-storage"))]
fn pmp_storage() -> Storage<PmpStorageBackend> {
    Storage::new(StubStorage::new())
}

























































fn pmp_user_presence() -> PmpUserPresence {
    #[cfg(feature = "up-always-present")]
    return AlwaysPresent;
    #[cfg(all(
        feature = "riscv-pmp-trusted-gpio15-presence",
        not(feature = "up-always-present")
    ))]
    return RawGpio15UserPresence::new();
    #[cfg(all(
        feature = "riscv-pmp-trusted-bootsel-presence",
        not(feature = "up-always-present")
    ))]
    return RiscvPmpBootselPresence::new();
    #[cfg(all(
        not(feature = "up-always-present"),
        not(any(
            feature = "riscv-pmp-trusted-gpio15-presence",
            feature = "riscv-pmp-trusted-bootsel-presence"
        ))
    ))]
    AlwaysPresent
}

































fn pmp_call_shared_memory() -> trusted_boundary::SharedMemoryRegion {
    #[cfg(feature = "riscv-pmp-ble-monitor-image")]
    {
        trusted_boundary::SharedMemoryRegion {
            start: manekey_rp::platform::rp2350::pmp::PMP_BLE_USER_WRITABLE_RAM_BASE as u32,
            end: manekey_rp::platform::rp2350::pmp::PMP_BLE_USER_WRITABLE_RAM_END as u32,
        }
    }
    #[cfg(not(feature = "riscv-pmp-ble-monitor-image"))]
    {
        trusted_boundary::SharedMemoryRegion {
            start: (&raw const __pmp_shared_start) as u32,
            end: (&raw const __pmp_shared_end) as u32,
        }
    }
}





/// # Safety
/// M-mode trap context only, with a live exclusively owned dispatcher and matching shared-memory policy.
/// Exclude concurrent user/DMA mutation throughout descriptor validation and dispatch.
pub unsafe fn dispatch_pmp_trusted_call(descriptor_ptr: u32) -> u32 {
    let shared_memory = pmp_call_shared_memory();
    let backend = unsafe {
        let ptr = PMP_TRUSTED_DISPATCHER_PTR;
        if ptr.is_null() {
            return status::BUSY;
        }
        &mut *ptr
    };
    #[cfg(feature = "riscv-pmp-composite-owner-common")]
    {
        use manekey::frontend::apdu::ApduHandler;
        let apps_ptr = unsafe { PMP_APPS_PTR };
        let Some(apps) = (unsafe { apps_ptr.as_ref() }) else {
            return status::BUSY;
        };
        let busy = apps.owns_pending(&()) || {
            #[cfg(feature = "riscv-pmp-composite-management-common")]
            {
                pmp_management_busy()
            }
            #[cfg(not(feature = "riscv-pmp-composite-management-common"))]
            {
                false
            }
        };
        unsafe {
            manekey::security::dispatch_trusted_call_from_shared_with_admission(
                shared_memory,
                descriptor_ptr,
                backend,
                |operation| {
                    !busy
                        || !matches!(
                            operation,
                            trusted_boundary::operation::SUBMIT_CBOR
                                | trusted_boundary::operation::SUBMIT_U2F
                        )
                },
            )
        }
    }
    #[cfg(not(feature = "riscv-pmp-composite-owner-common"))]
    unsafe {
        manekey::security::dispatch_trusted_call_from_shared(shared_memory, descriptor_ptr, backend)
    }
}



#[cfg(feature = "riscv-pmp-composite-owner-common")]
pub unsafe fn dispatch_pmp_apdu_call(descriptor_ptr: u32) -> u32 {
    let shared = pmp_call_shared_memory();
    let fido_ptr = unsafe { PMP_TRUSTED_DISPATCHER_PTR };
    let apps_ptr = unsafe { PMP_APPS_PTR };
    let Some(fido) = (unsafe { fido_ptr.as_ref() }) else {
        return status::BUSY;
    };
    let Some(apps) = (unsafe { apps_ptr.as_mut() }) else {
        return status::BUSY;
    };
    let fido_busy = fido.is_busy() || {
        #[cfg(feature = "riscv-pmp-composite-management-common")]
        {
            pmp_management_busy()
        }
        #[cfg(not(feature = "riscv-pmp-composite-management-common"))]
        {
            false
        }
    };
    unsafe {
        manekey::boundary::apdu_gateway::dispatch_from_shared_with_admission(
            shared,
            descriptor_ptr,
            apps,
            &mut (),
            &mut *core::ptr::addr_of_mut!(PMP_APDU_SCRATCH),
            |operation| !fido_busy || operation != trusted_boundary::operation::APDU_SUBMIT,
        )
    }
}


#[cfg(feature = "riscv-pmp-composite-management-common")]
pub unsafe fn dispatch_pmp_management_call(descriptor_ptr: u32) -> u32 {
    let shared = pmp_call_shared_memory();
    pump_pmp_management();
    let result = unsafe {
        manekey::boundary::management_gateway::dispatch_from_shared(
            shared,
            descriptor_ptr,
            |input, output| {
                use manekey::frontend::apdu::ApduHandler;
                if input.first() == Some(&0) {
                    let fido_busy = PMP_TRUSTED_DISPATCHER_PTR
                        .as_ref()
                        .is_none_or(|fido| fido.is_busy());
                    let apdu_busy = PMP_APPS_PTR
                        .as_ref()
                        .is_none_or(|apps| apps.owns_pending(&()));
                    if fido_busy || apdu_busy || pmp_management_busy() {
                        *output = [0, 0];
                        return true;
                    }
                }
                PMP_MANAGEMENT.exchange(input, output)
            },
        )
    };
    pump_pmp_management();
    result
}







/// # Safety
/// M-mode trap context only; exclusively own bond Flash and validated user buffers during copies.
/// Exclude concurrent DMA/user mutation; bond storage is transport-owned, not private-key isolation.
pub unsafe fn dispatch_pmp_ble_bond(operation: u32, buffer_ptr: u32) -> u32 {
    use manekey::boundary::riscv_pmp::BLE_BOND_STATUS_DENIED;
    #[cfg(feature = "riscv-pmp-ble-monitor-bond-storage")]
    use manekey::boundary::riscv_pmp::{
        BLE_BOND_OP_CLEAR, BLE_BOND_OP_LOAD, BLE_BOND_OP_STORE, BLE_BOND_STATUS_FAILED,
        BLE_BOND_STATUS_INVALID, BLE_BOND_STATUS_NOT_FOUND, BLE_BOND_STATUS_OK,
    };

    #[cfg(not(feature = "riscv-pmp-ble-monitor-bond-storage"))]
    {
        let _ = (operation, buffer_ptr);
        return BLE_BOND_STATUS_DENIED;
    }

    #[cfg(feature = "riscv-pmp-ble-monitor-bond-storage")]
    {
        let mut storage = RiscvBleBondFlashStorage::new();
        match operation {
            BLE_BOND_OP_LOAD | BLE_BOND_OP_STORE => {
                if !manekey::boundary::riscv_pmp::fixed_buffer_is_in_region(
                    buffer_ptr,
                    BLE_BOND_RECORD_LEN,
                    manekey_rp::platform::rp2350::pmp::PMP_BLE_USER_WRITABLE_RAM_BASE,
                    manekey_rp::platform::rp2350::pmp::PMP_BLE_USER_WRITABLE_RAM_END,
                ) {
                    return BLE_BOND_STATUS_INVALID;
                }

                if operation == BLE_BOND_OP_LOAD {
                    let mut loaded = None;
                    storage.load_bonds(|bond| loaded = Some(bond));
                    let Some(bond) = loaded else {
                        return BLE_BOND_STATUS_NOT_FOUND;
                    };
                    let encoded = bond.encode();
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            encoded.as_ptr(),
                            buffer_ptr as *mut u8,
                            encoded.len(),
                        );
                    }
                    BLE_BOND_STATUS_OK
                } else {
                    let mut encoded = [0u8; BLE_BOND_RECORD_LEN];
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            buffer_ptr as *const u8,
                            encoded.as_mut_ptr(),
                            encoded.len(),
                        );
                    }
                    let Some(bond) = StoredBleBond::decode(&encoded).filter(|bond| bond.is_bonded)
                    else {
                        return BLE_BOND_STATUS_INVALID;
                    };
                    if storage.store_bond(bond) {
                        BLE_BOND_STATUS_OK
                    } else {
                        BLE_BOND_STATUS_FAILED
                    }
                }
            }
            BLE_BOND_OP_CLEAR if buffer_ptr == 0 => {
                if storage.clear_bonds() {
                    BLE_BOND_STATUS_OK
                } else {
                    BLE_BOND_STATUS_FAILED
                }
            }
            BLE_BOND_OP_CLEAR => BLE_BOND_STATUS_INVALID,
            _ => BLE_BOND_STATUS_DENIED,
        }
    }
}

#[cfg(not(feature = "riscv-flash-managed-keys"))]
compile_error!("Public products require riscv-flash-managed-keys");
