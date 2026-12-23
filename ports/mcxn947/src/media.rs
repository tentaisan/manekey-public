



use manekey::{application::ObjectError, storage_region::FixedPageRegion};
use manekey_platform_support::object_media::{
    Flash, Layout, deferred_commit::DeferredJournal, profiles,
};

const ERASE: usize = 8192;
const PHRASE: usize = 16;
pub const MEDIA_START: u32 = 0x001c_0000;
pub const MEDIA_END: u32 = 0x0020_0000;
pub const SNAPSHOT_BYTES: usize = 8 * 1024;

const fn journal(base: usize) -> FixedPageRegion {
    FixedPageRegion::new(base, ERASE, 2)
}

pub const FIDO_CREDENTIAL: FixedPageRegion = journal(0x001c_0000);
pub const FIDO_PIN: FixedPageRegion = journal(0x001c_4000);
pub const FIDO_ROOT: FixedPageRegion = journal(0x001c_8000);
pub const PIV: Layout = profiles::PIV.layout(
    journal(0x001c_c000),
    FixedPageRegion::new(0x001d_0000, SNAPSHOT_BYTES, 2),
);
pub const OPENPGP: Layout = profiles::OPENPGP.layout(
    journal(0x001e_0000),
    FixedPageRegion::new(0x001e_4000, SNAPSHOT_BYTES, 2),
);

const _: () = {
    let regions = [
        FIDO_CREDENTIAL,
        FIDO_PIN,
        FIDO_ROOT,
        PIV.root,
        PIV.snapshots,
        OPENPGP.root,
        OPENPGP.snapshots,
    ];
    let mut end = MEDIA_START as usize;
    let mut i = 0;
    while i < regions.len() {
        let region = regions[i];
        assert!(region.base() >= end);
        assert!(region.base() % ERASE == 0 && region.page_size() % ERASE == 0);
        end = region.base() + region.len();
        i += 1;
    }
    assert!(end <= MEDIA_END as usize);
};



pub trait InternalFlash {
    fn read(&self, address: u32, output: &mut [u8]) -> Result<(), ObjectError>;
    fn erase_sector(&self, address: u32) -> Result<(), ObjectError>;
    fn program(&self, address: u32, phrases: &[u8]) -> Result<(), ObjectError>;
}

#[derive(Clone, Copy)]
pub struct Media<I>(pub I);

impl<I> Media<I> {
    fn check(address: u32, len: usize) -> Result<(), ObjectError> {
        let len = u32::try_from(len).map_err(|_| ObjectError::Denied)?;
        let end = address.checked_add(len).ok_or(ObjectError::Denied)?;
        if address < MEDIA_START || address >= MEDIA_END || end > MEDIA_END {
            return Err(ObjectError::Denied);
        }
        Ok(())
    }
}

impl<I: InternalFlash> Media<I> {
    pub fn fido_pages(self, region: FixedPageRegion) -> Result<DeferredJournal<Self>, ObjectError> {
        if ![FIDO_CREDENTIAL, FIDO_PIN, FIDO_ROOT]
            .iter()
            .any(|allowed| {
                allowed.base() == region.base()
                    && allowed.page_size() == region.page_size()
                    && allowed.page_count() == region.page_count()
            })
        {
            return Err(ObjectError::Denied);
        }
        DeferredJournal::new(self, region)
    }
}

impl<I: InternalFlash> Flash for Media<I> {
    const WRITE_SIZE: usize = PHRASE;
    const ERASE_SIZE: usize = ERASE;

    fn capacity(&self) -> usize {
        MEDIA_END as usize
    }

    fn erase_range_valid(&self, start: u32, end: u32) -> bool {
        start >= MEDIA_START
            && start < end
            && end <= MEDIA_END
            && start as usize % ERASE == 0
            && end as usize % ERASE == 0
    }

    fn read(&self, address: u32, output: &mut [u8]) -> Result<(), ObjectError> {
        Self::check(address, output.len())?;
        self.0.read(address, output)
    }

    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        if !self.erase_range_valid(start, end) {
            return Err(ObjectError::Denied);
        }
        for address in (start..end).step_by(ERASE) {
            self.0.erase_sector(address)?;
        }
        Ok(())
    }

    fn program(&self, address: u32, data: &[u8]) -> Result<(), ObjectError> {
        Self::check(address, data.len())?;
        if data.is_empty() || address as usize % PHRASE != 0 || data.len() % PHRASE != 0 {
            return Err(ObjectError::Denied);
        }
        self.0.program(address, data)
    }

    fn replace(&self, address: u32, data: &[u8]) -> Result<(), ObjectError> {
        Self::check(address, data.len())?;
        if data.len() != ERASE {
            return Err(ObjectError::Denied);
        }
        self.erase(address, address + ERASE as u32)?;
        self.program(address, data)
    }
}
