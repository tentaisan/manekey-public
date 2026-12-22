

use manekey::{
    application::{
        ObjectError,
        snapshot::{
            SnapshotStorage,
            wrapped::{Banks, compact::Compact},
        },
    },
    crypto_service::key_wrap::SoftwareKey,
};

struct Single<B, const N: usize> {
    banks: B,
    visible: usize,
}

impl<B: Banks, const N: usize> Banks for Single<B, N> {
    fn read(&mut self, bank: usize, offset: usize, out: &mut [u8]) -> Result<(), ObjectError> {
        if bank >= 2 || offset.checked_add(out.len()).is_none_or(|end| end > N) {
            return Err(ObjectError::Denied);
        }
        if bank == self.visible {
            self.banks.read(bank, offset, out)
        } else {
            out.fill(0xff);
            Ok(())
        }
    }
    fn erase(&mut self, _: usize) -> Result<(), ObjectError> {
        Err(ObjectError::Denied)
    }
    fn program(&mut self, _: usize, _: usize, _: &[u8]) -> Result<(), ObjectError> {
        Err(ObjectError::Denied)
    }
}



pub fn qualify<B: Banks, const N: usize>(
    mut banks: impl FnMut(usize) -> Result<B, ObjectError>,
    wrapping_key: &[u8; 32],
    context: [u8; 8],
) -> Result<(), ObjectError> {
    let mut found = 0;
    for visible in 0..2 {
        let mut store = Compact::<_, _, N>::new(
            Single::<_, N> {
                banks: banks(visible)?,
                visible,
            },
            SoftwareKey::new(wrapping_key),
            context,
        );
        match store.load(&mut [0u8; 1]) {
            Ok(None) => {}
            Ok(Some(_)) | Err(ObjectError::BufferTooSmall) => found += 1,
            Err(error) => return Err(error),
        }
    }
    if found == 2 {
        Ok(())
    } else {
        Err(ObjectError::Missing)
    }
}
