
pub use super::flash_media::FlashRef;
#[cfg(any(
    all(feature = "rp-composite", not(feature = "rp2350-zero-2m-composite")),
    any()                            ,
    any()
))]
use crate::platform::rp2350::flash_layout;
use manekey_platform_support::object_media::{self as shared, binding::Binding, profiles};
pub use shared::WrappingKey;

pub const BANK_SIZE: usize = 32768;
pub const OBJECT_CAPACITY: usize = BANK_SIZE - 64;
pub type SnapshotBanks<'a> = shared::SnapshotBanks<FlashRef<'a>, BANK_SIZE>;
pub type Objects<'a> = shared::Objects<FlashRef<'a>, BANK_SIZE, OBJECT_CAPACITY>;


type Media = Binding<BANK_SIZE, OBJECT_CAPACITY>;

#[cfg(any(feature = "rp-piv-runtime", feature = "rp-composite-common"))]
pub const PIV: Media = Media::new(profiles::PIV.layout(
    super::flash_layout::PIV_ROOT,
    super::flash_layout::PIV_SNAPSHOTS,
));
#[cfg(all(feature = "rp-composite", not(feature = "rp2350-zero-2m-composite")))]
pub const OPENPGP: Media = Media::new(
    profiles::OPENPGP.layout(flash_layout::OPENPGP_ROOT, flash_layout::OPENPGP_SNAPSHOTS),
);
#[cfg(any(
    feature = "rp2350-zero-2m-composite",
    all(feature = "rp2040-openpgp-media", not(feature = "rp-composite"))
))]
pub const OPENPGP: Media = Media::new(profiles::OPENPGP.layout(
    super::flash_layout::OPENPGP_ROOT,
    super::flash_layout::OPENPGP_SNAPSHOTS,
));
