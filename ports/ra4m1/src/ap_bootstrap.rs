
use crate::{entropy, storage, wrapped_keys};
use manekey::{crypto_service::entropy::HmacDrbgEntropy, presence::UserPresence, user_interface::AtomicUiStatus};




#[inline(never)]
fn existing_root(
    flash: &'static storage::SharedFlash,
    rng: &mut HmacDrbgEntropy<entropy::SceEntropy>,
) -> zeroize::Zeroizing<[u8; 32]> {
    wrapped_keys::open_detailed(flash, rng, false)
        .unwrap_or_else(|error| match error {
            wrapped_keys::OpenError::FlashBorrow => panic!("wrapped root flash borrow"),
            wrapped_keys::OpenError::FlashRead => panic!("wrapped root flash read"),
            wrapped_keys::OpenError::MissingOwner => panic!("wrapped root owner missing"),
            wrapped_keys::OpenError::InvalidOwner => panic!("wrapped root owner invalid"),
            wrapped_keys::OpenError::HardwareKey => panic!("wrapped root hardware key"),
            wrapped_keys::OpenError::KeyJournal => panic!("wrapped root journal"),
            wrapped_keys::OpenError::Setup => panic!("wrapped root setup"),
        })
        .load_root()
        .expect("existing root")
}

pub async fn authorize_blank_media<P: UserPresence>(
    flash: &'static storage::SharedFlash,
    rng: &mut HmacDrbgEntropy<entropy::SceEntropy>,
    presence: &mut P,
    status: &AtomicUiStatus,
    blank: fn() -> Result<bool, manekey::application::ObjectError>,
) -> bool {
    use manekey::presence::{PresenceCondition, PresenceStatus, PresenceUiHint};
    let expected_root = existing_root(flash, rng);
    if !blank().expect("AP physical blank check") {
        return false;
    }
    status.set(PresenceUiHint::TouchRequired);

    while presence.is_present() {
        embassy_time::Timer::after_millis(5).await;
    }
    assert!(
        presence.begin_confirmation(PresenceCondition::Touch),
        "bootstrap presence unavailable"
    );
    let confirmed = loop {
        match presence.poll() {
            PresenceStatus::Pending => embassy_time::Timer::after_millis(5).await,
            PresenceStatus::Confirmed => break true,
            PresenceStatus::TimedOut => break false,
        }
    };
    presence.cancel();
    status.set(PresenceUiHint::Idle);
    assert!(confirmed, "bootstrap presence denied");
    assert!(blank().expect("AP physical recheck"), "AP media changed");
    let current_root = existing_root(flash, rng);
    assert!(
        current_root
            .iter()
            .zip(expected_root.iter())
            .fold(0u8, |difference, (a, b)| difference | (a ^ b))
            == 0,
        "FIDO root changed"
    );
    true
}
