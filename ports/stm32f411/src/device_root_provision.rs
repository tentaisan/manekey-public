







use manekey::crypto_service::entropy::EntropySource;
use zeroize::Zeroizing;

pub const SECTOR_START: u32 = 0xc000;
pub const SECTOR_SIZE: usize = 0x4000;
const MAGIC: &[u8; 8] = b"MKF4KEY1";


pub trait Flash {
    fn read(&mut self, offset: u32, out: &mut [u8]) -> Result<(), ()>;
    fn program(&mut self, offset: u32, data: &[u8]) -> Result<(), ()>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    NotBlank,
    Entropy,
    InvalidEntropy,
    Flash,
    Verification,
}




pub fn open_or_create<F: Flash, E: EntropySource>(
    flash: &mut F,
    entropy: &mut E,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut first = Zeroizing::new([0u8; 48]);
    let mut second = Zeroizing::new([0u8; 48]);
    flash
        .read(SECTOR_START, &mut *first)
        .map_err(|_| Error::Flash)?;
    flash
        .read(SECTOR_START, &mut *second)
        .map_err(|_| Error::Flash)?;
    let different = first
        .iter()
        .zip(second.iter())
        .fold(0u8, |v, (a, b)| v | (a ^ b));
    if different != 0 {
        return Err(Error::Verification);
    }
    if &first[..8] == MAGIC && first[16..].iter().any(|&b| b != 0xff) {
        let mut root = Zeroizing::new([0u8; 32]);
        root.copy_from_slice(&first[16..]);
        return Ok(root);
    }
    if first.iter().any(|&b| b != 0xff) {
        return Err(Error::NotBlank);
    }
    create(flash, entropy)
}


#[inline(never)]
pub fn verify_blank_sector<F: Flash>(flash: &mut F) -> Result<(), Error> {
    let mut scan = [0u8; 64];
    for _ in 0..2 {
        for offset in (0..SECTOR_SIZE).step_by(scan.len()) {
            flash
                .read(SECTOR_START + offset as u32, &mut scan)
                .map_err(|_| Error::Flash)?;
            if scan.iter().any(|&b| b != 0xff) {
                return Err(Error::NotBlank);
            }
        }
    }
    Ok(())
}



pub fn create<F: Flash, E: EntropySource>(
    flash: &mut F,
    entropy: &mut E,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    verify_blank_sector(flash)?;
    let mut root = Zeroizing::new([0u8; 32]);
    entropy
        .fill_entropy(&mut *root)
        .map_err(|_| Error::Entropy)?;
    // Existing readers reject an all-erased root; this is not an entropy health test.
    if root.iter().all(|&b| b == 0xff) {
        return Err(Error::InvalidEntropy);
    }
    flash
        .program(SECTOR_START + 16, &*root)
        .map_err(|_| Error::Flash)?;
    let mut image = Zeroizing::new([0u8; 48]);
    flash
        .read(SECTOR_START, &mut *image)
        .map_err(|_| Error::Flash)?;
    if image[..16] != [0xff; 16] || image[16..] != root[..] {
        return Err(Error::Verification);
    }
    // The first eight bytes are the legacy validity marker; program in one operation.
    flash
        .program(SECTOR_START, MAGIC)
        .map_err(|_| Error::Flash)?;
    flash
        .read(SECTOR_START, &mut *image)
        .map_err(|_| Error::Flash)?;
    if &image[..8] != MAGIC || image[8..16] != [0xff; 8] || image[16..] != root[..] {
        return Err(Error::Verification);
    }
    Ok(root)
}
