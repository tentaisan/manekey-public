use super::Layout;
#[cfg(feature = "fido-media")]
use manekey::application::{ObjectBackend, ObjectError, object_pages::ObjectPages};
use manekey::{
    application::{ApplicationId, ObjectId},
    storage_region::FixedPageRegion,
};

#[derive(Clone, Copy)]
pub struct Profile {
    pub owner: ApplicationId,
    pub root_domain: [u8; 8],
    pub snapshot_domain: [u8; 8],
    pub wrapping_salt: &'static [u8],
}
impl Profile {
    pub const fn layout(self, root: FixedPageRegion, snapshots: FixedPageRegion) -> Layout {
        Layout {
            root,
            snapshots,
            root_domain: self.root_domain,
            snapshot_domain: self.snapshot_domain,
            wrapping_salt: self.wrapping_salt,
            owner: self.owner,
        }
    }
}
pub const PIV: Profile = Profile {
    owner: ApplicationId::Piv,
    root_domain: *b"RP-PIV01",
    snapshot_domain: *b"PIVOBJ01",
    wrapping_salt: b"ManeKey PIV",
};
pub const OPENPGP: Profile = Profile {
    owner: ApplicationId::OpenPgp,
    root_domain: *b"RP-OPG01",
    snapshot_domain: *b"OPGOBJ01",
    wrapping_salt: b"ManeKey OpenPGP",
};
pub const ATECC_FIDO: Profile = Profile {
    owner: ApplicationId::Fido,
    root_domain: *b"RP-ATE01",
    snapshot_domain: *b"ATEOBJ01",
    wrapping_salt: b"ManeKey ATECC",
};

pub const SLOT_FIRST: u16 = 0;
pub const CREDENTIAL_FIRST: ObjectId = ObjectId(0xff00);
pub const STOP_OBJECT: ObjectId = ObjectId(u16::MAX);
const _: () = assert!(
    CREDENTIAL_FIRST.0 as usize + manekey::ctaphid::storage::STORAGE_PAGE_COUNT
        <= STOP_OBJECT.0 as usize
);

#[cfg(feature = "fido-media")]
pub fn credential_pages<B: ObjectBackend>(objects: B) -> Result<ObjectPages<B>, ObjectError> {
    ObjectPages::new(objects, ApplicationId::Fido, CREDENTIAL_FIRST)
}
