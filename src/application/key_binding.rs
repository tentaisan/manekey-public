

use super::{ApplicationId, ObjectId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyBinding {
    pub owner: ApplicationId,
    pub object: ObjectId,
    pub spki_sha256: [u8; 32],
}
impl KeyBinding {
    pub fn matches(&self, current: &Self) -> bool {
        self == current
    }
}
