
use manekey::application::{ObjectError, snapshot::SnapshotStorage};
use zeroize::Zeroize;

pub struct RamSnapshot<const N: usize> {
    bytes: [u8; N],
    length: usize,
}
impl<const N: usize> RamSnapshot<N> {
    pub const fn blank() -> Self {
        Self {
            bytes: [0; N],
            length: 0,
        }
    }
}
impl<const N: usize> SnapshotStorage for RamSnapshot<N> {
    fn load(&mut self, output: &mut [u8]) -> Result<Option<usize>, ObjectError> {
        if self.length == 0 {
            return Ok(None);
        }
        let destination = output
            .get_mut(..self.length)
            .ok_or(ObjectError::BufferTooSmall)?;
        destination.copy_from_slice(&self.bytes[..self.length]);
        Ok(Some(self.length))
    }
    fn publish(&mut self, snapshot: &[u8]) -> Result<(), ObjectError> {
        if snapshot.is_empty() || snapshot.len() > N {
            return Err(ObjectError::Full);
        }
        self.bytes.zeroize();
        self.bytes[..snapshot.len()].copy_from_slice(snapshot);
        self.length = snapshot.len();
        Ok(())
    }
}
impl<const N: usize> Drop for RamSnapshot<N> {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}
