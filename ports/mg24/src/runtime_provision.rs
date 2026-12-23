
use crate::media_layout::{self as layout, Domain};
use manekey::{
    application::{ApplicationId, ObjectError},
    crypto_service::entropy::EntropySource,
};
use manekey_platform_support::object_media::{
    Flash, load_existing_root, page_stride::PageSlots, profiles::Profile,
};
use zeroize::Zeroizing;

pub const ROOT_DOMAIN: [u8; 8] = *b"MG24B001";
pub(crate) const PROFILE: Profile = Profile {
    owner: ApplicationId::Fido,
    root_domain: ROOT_DOMAIN,
    snapshot_domain: *b"MG24C001",
    wrapping_salt: b"ManeKey MG24 runtime root setup",
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Fresh,
    Blank,
    Provisioned,
    Verified,
    Failed,
}
pub struct Setup<F> {
    flash: F,
    phase: Phase,
}
impl<F: Flash + Clone> Setup<F> {


    pub fn new(flash: F) -> Self {
        Self {
            flash,
            phase: Phase::Fresh,
        }
    }
    pub fn phase(&self) -> Phase {
        self.phase
    }
    fn enter(&mut self, expected: Phase) -> Result<(), ObjectError> {
        let previous = self.phase;
        self.phase = Phase::Failed;
        if previous != expected {
            return Err(ObjectError::Denied);
        }
        Ok(())
    }
    pub fn inspect(&mut self) -> Result<(), ObjectError> {
        self.enter(Phase::Fresh)?;
        crate::media_bootstrap::blank_candidate(&self.flash)?;
        self.phase = Phase::Blank;
        Ok(())
    }


    pub fn provision(&mut self, entropy: &mut impl EntropySource) -> Result<(), ObjectError> {
        self.enter(Phase::Blank)?;
        crate::media_bootstrap::provision_blank_root(self.flash.clone(), entropy, PROFILE)?;
        self.phase = Phase::Provisioned;
        Ok(())
    }


    pub fn verify(&mut self) -> Result<(), ObjectError> {
        self.enter(Phase::Provisioned)?;
        let logical = PageSlots::<_, 8192, 4096>::new(self.flash.clone())?;
        drop(load_existing_root(
            logical,
            layout::logical_region(Domain::Root),
            ROOT_DOMAIN,
        )?);
        let roots = [
            layout::page_address(Domain::Root, 0).unwrap(),
            layout::page_address(Domain::Root, 1).unwrap(),
        ];
        let mut bytes = Zeroizing::new([0; 64]);
        for offset in (0..self.flash.capacity()).step_by(bytes.len()) {
            let address = layout::MEDIA_START + offset as u32;
            if roots
                .iter()
                .any(|start| (*start..*start + 4096).contains(&address))
            {
                continue;
            }
            self.flash.read(offset as u32, &mut bytes[..])?;
            if bytes.iter().any(|byte| *byte != 0xff) {
                return Err(ObjectError::Corrupt);
            }
        }
        self.phase = Phase::Verified;
        Ok(())
    }
}
