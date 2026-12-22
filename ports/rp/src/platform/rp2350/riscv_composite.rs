
use super::{
    flash_layout, riscv_object_media::ObjectFlash, riscv_token_clock::Rp2350RiscvTokenClock,
};
use manekey::{
    application::ObjectError, authorization::AuthorizationClock,
    crypto_service::entropy::EntropySource, ctaphid::pin_uv_auth::PinUvAuthTokenClock,
};
#[cfg(any(
    feature = "riscv-pmp-composite-owner-common",
    not(any(
        feature = "riscv-composite-mixed-cooperative-experimental",
        feature = "riscv-composite-full-cooperative-experimental"
    ))
))]
use manekey_mbedtls_rsa::MbedRsa;
use manekey_platform_support::{
    composite as shared,
    object_media::{Flash, binding::Binding, profiles},
};

pub const BANK_SIZE: usize = 32768;
pub const OBJECT_CAPACITY: usize = BANK_SIZE - 64;
type Media = Binding<BANK_SIZE, OBJECT_CAPACITY>;
const PIV: Media =
    Media::new(profiles::PIV.layout(flash_layout::PIV_ROOT, flash_layout::PIV_SNAPSHOTS));
const OPENPGP: Media = Media::new(
    profiles::OPENPGP.layout(flash_layout::OPENPGP_ROOT, flash_layout::OPENPGP_SNAPSHOTS),
);

pub struct Clock;
impl AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        Rp2350RiscvTokenClock.now_ms()
    }
}
#[cfg(any(
    feature = "riscv-pmp-composite-owner-common",
    not(any(
        feature = "riscv-composite-mixed-cooperative-experimental",
        feature = "riscv-composite-full-cooperative-experimental"
    ))
))]
type Rsa<E> = MbedRsa<E>;
#[cfg(all(
    not(feature = "riscv-pmp-composite-owner-common"),
    any(
        feature = "riscv-composite-mixed-cooperative-experimental",
        feature = "riscv-composite-full-cooperative-experimental"
    )
))]
type Rsa<E> = manekey_mbedtls_rsa::CooperativeProvider<E, fn() -> bool>;
pub type Piv<E, F = ObjectFlash> =
    shared::media::Piv<F, E, Clock, Rsa<E>, BANK_SIZE, OBJECT_CAPACITY>;
#[cfg(not(feature = "riscv-composite-mixed-cooperative-experimental"))]
pub type OpenPgp<E, F = ObjectFlash> =
    shared::media::OpenPgp<F, E, Rsa<E>, BANK_SIZE, OBJECT_CAPACITY>;
#[cfg(feature = "riscv-composite-mixed-cooperative-experimental")]
pub type OpenPgp<E, F = ObjectFlash> =
    shared::media::OpenPgp<F, E, manekey::crypto_service::rsa::NoRsa, BANK_SIZE, OBJECT_CAPACITY>;
pub type Applications<E, F = ObjectFlash> = shared::Applications<Piv<E, F>, OpenPgp<E, F>>;
pub type Router<E, F = ObjectFlash> = shared::Router<Piv<E, F>, OpenPgp<E, F>>;

pub fn router<E: EntropySource, F: Flash + Clone>() -> Router<E, F> {
    shared::router()
}



#[cfg(any(
    feature = "riscv-composite-physical-bootstrap",
    feature = "riscv-pmp-composite-bootstrap",
    feature = "riscv-pmp-ble-monitor-3ap-link-experiment"
))]
pub fn check_blank_setup<F: Flash + Clone>(
    flash: &F,
) -> Result<manekey::ctaphid::managed_key_open::SetupState, ObjectError> {
    use crate::platform::rp::storage::{
        PIN_STORAGE_REGION, RiscvFlashStorage, RiscvManagedKeyFlashStorage,
    };
    let mut records = manekey::ctaphid::storage::Storage::new(RiscvFlashStorage::new());
    let state = crate::platform::rp::key_store::inspect_classical(
        RiscvManagedKeyFlashStorage,
        &mut records,
    )
    .map_err(|_| ObjectError::Denied)?;
    if state == manekey::ctaphid::managed_key_open::SetupState::Blank {
        let end = PIN_STORAGE_REGION.end().ok_or(ObjectError::Denied)?;
        let mut bytes = [0; 64];
        for offset in (PIN_STORAGE_REGION.base()..end).step_by(bytes.len()) {
            let n = (end - offset).min(bytes.len());
            flash.read(offset as u32, &mut bytes[..n])?;
            if bytes[..n].iter().any(|byte| *byte != 0xff) {
                return Err(ObjectError::Denied);
            }
        }
    }
    shared::media::preflight_blank_pair(flash, PIV, OPENPGP)?;
    Ok(state)
}


pub fn open<E: EntropySource + Copy, F: Flash + Clone>(
    flash: F,
    entropy: E,
    setup: bool,
    #[cfg(any(
        feature = "riscv-pmp-composite-owner-common",
        feature = "riscv-composite-mixed-cooperative-experimental",
        feature = "riscv-composite-full-cooperative-experimental"
    ))]
    progress: fn() -> bool,
) -> Result<Applications<E, F>, ObjectError> {
    #[cfg(feature = "riscv-pmp-composite-owner-common")]
    let _ = progress;
    #[cfg(feature = "riscv-composite-mixed-cooperative-experimental")]
    if setup {
        return Err(ObjectError::Denied);
    }
    Ok(Applications::new(
        shared::media::open_piv(
            flash.clone(),
            PIV,
            entropy,
            Clock,
            #[cfg(not(any(
                feature = "riscv-pmp-composite-owner-common",
                feature = "riscv-composite-mixed-cooperative-experimental",
                feature = "riscv-composite-full-cooperative-experimental"
            )))]
            Rsa::new(entropy),
            #[cfg(all(
                not(feature = "riscv-pmp-composite-owner-common"),
                any(
                    feature = "riscv-composite-mixed-cooperative-experimental",
                    feature = "riscv-composite-full-cooperative-experimental"
                )
            ))]
            Rsa::new(entropy, progress),
            #[cfg(feature = "riscv-pmp-composite-owner-common")]
            Rsa::new(entropy)
                .with_restartable_keygen()
                .with_restartable_private(),
            setup,
        )?,
        #[cfg(not(any(
            feature = "riscv-pmp-composite-owner-common",
            feature = "riscv-composite-mixed-cooperative-experimental",
            feature = "riscv-composite-full-cooperative-experimental"
        )))]
        shared::media::open_openpgp(flash, OPENPGP, entropy, Rsa::new(entropy), setup)?,
        #[cfg(all(
            feature = "riscv-composite-full-cooperative-experimental",
            not(feature = "riscv-pmp-composite-owner-common")
        ))]
        shared::media::open_openpgp(flash, OPENPGP, entropy, Rsa::new(entropy, progress), setup)?,
        #[cfg(feature = "riscv-pmp-composite-owner-common")]
        shared::media::open_openpgp(
            flash,
            OPENPGP,
            entropy,
            Rsa::new(entropy)
                .with_restartable_keygen()
                .with_restartable_private(),
            setup,
        )?,
        #[cfg(feature = "riscv-composite-mixed-cooperative-experimental")]
        manekey_platform_support::object_media::applications::open_existing_openpgp_ecc(
            flash, OPENPGP, entropy,
        )?,
    ))
}
