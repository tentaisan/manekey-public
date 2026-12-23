
extern crate alloc;

use alloc::boxed::Box;
#[cfg(not(any(feature = "ble-dual-task", feature = "ble-dual-core")))]
use manekey::frontend::apdu::{ApduHandler, ApduOutcome, ApduReply};
use manekey_esp32::{
    ap_composite,
    entropy::EspEntropy,
    flash_region::{EspFlashRegion, EspFlashStorageSource},
    object_flash::EspObjectFlash,
    storage::SharedEspFlash,
};

const BANK: usize = 8192;
const OBJECTS: usize = BANK - 64;
type Apps = ap_composite::Apps<'static, EspEntropy, EspEntropy, Clock, BANK, OBJECTS>;
type Router =
    ap_composite::AppRouter<'static, EspEntropy, EspEntropy, Clock, BANK, OBJECTS, 1024, 1024>;
#[cfg(not(any(feature = "ble-dual-task", feature = "ble-dual-core")))]
type Direct = manekey::boundary::direct_apdu::DirectApdu<Router, Apps>;
#[cfg(any(feature = "ble-dual-task", feature = "ble-dual-core"))]
pub type Worker = manekey::boundary::apdu_mailbox::Worker<Router, Apps, 1024, 1026>;

pub struct Clock;
impl manekey::authorization::AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        #[cfg(feature = "ble")]
        {
            embassy_time::Instant::now().as_millis()
        }
        #[cfg(not(feature = "ble"))]
        {
            esp_hal::time::Instant::now()
                .duration_since_epoch()
                .as_millis()
        }
    }
}

#[cfg(not(any(feature = "ble-dual-task", feature = "ble-dual-core")))]
pub struct Handle(&'static mut Direct);
#[cfg(not(any(feature = "ble-dual-task", feature = "ble-dual-core")))]
impl ApduHandler<()> for Handle {
    fn handle_apdu<'a>(&'a mut self, c: &mut (), b: &[u8]) -> ApduOutcome<'a> {
        self.0.handle_apdu(c, b)
    }
    fn poll_deferred<'a>(&'a mut self, c: &mut ()) -> Option<ApduReply<'a>> {
        self.0.poll_deferred(c)
    }
    fn poll_cancel(&mut self, c: &mut ()) {
        self.0.poll_cancel(c)
    }
    fn response_consumed(&mut self, c: &mut ()) {
        self.0.response_consumed(c)
    }
    fn owns_pending(&self, c: &()) -> bool {
        self.0.owns_pending(c)
    }
    fn disconnect(&mut self, c: &mut ()) {
        self.0.disconnect(c)
    }
    fn cancel_exchange(&mut self, c: &mut ()) {
        self.0.cancel_exchange(c)
    }
}

#[inline(never)]
fn open_apps(flash: &'static SharedEspFlash<'static>) -> Apps {
    use manekey::storage_region::FixedPageRegion;
    use manekey_platform_support::object_media::{binding::Binding, profiles};

    let reserved = [EspFlashRegion {
        base: manekey_esp32::board::FLASH_MANAGED_BASE,
        len: 0x7000,
        source: EspFlashStorageSource::Fallback,
    }];
    let [piv, pgp] = ap_composite::resolve_media_partitions(flash, &reserved)
        .expect("explicit AP partitions required");
    assert!(piv.len >= 0x6000 && pgp.len >= 0x6000, "AP media too small");
    #[cfg(feature = "pmp-ap-media")]
    assert!(
        manekey_esp32::pmp_boundary::ap_private_flash_region_allowed(piv.base, piv.len)
            && manekey_esp32::pmp_boundary::ap_private_flash_region_allowed(pgp.base, pgp.len),
        "AP media outside PMP private Flash window"
    );
    let binding = |profile: manekey_platform_support::object_media::profiles::Profile,
                   base: u32| {
        Binding::<BANK, OBJECTS>::new(profile.layout(
            FixedPageRegion::new(base as usize, 4096, 2),
            FixedPageRegion::new(base as usize + 8192, BANK, 2),
        ))
    };
    let piv_flash = EspObjectFlash::new(flash, piv).expect("PIV flash");
    let pgp_flash = EspObjectFlash::new(flash, pgp).expect("OpenPGP flash");
    let piv_binding = binding(profiles::PIV, piv.base);
    let pgp_binding = binding(profiles::OPENPGP, pgp.base);
    #[cfg(feature = "c5-radio-ap-entropy")]
    let (pe, oe) = (
        manekey_esp32::entropy::build_radio_entropy(),
        manekey_esp32::entropy::build_radio_entropy(),
    );
    #[cfg(not(feature = "c5-radio-ap-entropy"))]
    let (pe, oe) = (
        manekey_esp32::entropy::build_trng_entropy(),
        manekey_esp32::entropy::build_trng_entropy(),
    );
































    let apps = ap_composite::open_existing(
        piv_flash,
        piv_binding,
        pe,
        Clock,
        pgp_flash,
        pgp_binding,
        oe,
        &reserved,
    );
    let apps = apps.expect("AP media unavailable");
    #[cfg(feature = "h2-ap-hw-ecc")]
    {
        let mut apps = apps;
        apps.piv.set_p256_point(&manekey_esp32::ecc_point::P256_HW);
        apps.openpgp
            .set_p256_point(&manekey_esp32::ecc_point::P256_HW);
        return apps;
    }
    #[cfg(not(feature = "h2-ap-hw-ecc"))]
    apps
}

#[cfg(not(any(feature = "ble-dual-task", feature = "ble-dual-core")))]
pub fn open(flash: &'static SharedEspFlash<'static>) -> Handle {
    let apps = open_apps(flash);
    Handle(Box::leak(Box::new(Direct::new(
        manekey_platform_support::composite::router_with_chaining_capacity(),
        apps,
    ))))
}

#[cfg(any(feature = "ble-dual-task", feature = "ble-dual-core"))]
pub fn worker(flash: &'static SharedEspFlash<'static>) -> &'static mut Worker {
    Box::leak(Box::new(ap_composite::worker::<
        _,
        _,
        _,
        BANK,
        OBJECTS,
        1024,
        1024,
        1024,
        1026,
    >(open_apps(flash))))
}
