
use super::se_rng_transaction::{Mailbox, TrngTransaction};
use core::ptr::{addr_of_mut, read_volatile, write_volatile};
use zeroize::Zeroize;

#[repr(C, align(4))]
struct Transfer {
    descriptor: [u32; 3],
    output: [u32; 8],
}

// Remains alive even after a timeout: SE DMA must never reference a dead stack.
#[unsafe(export_name = "manekey_mg24_trng_transfer")]
#[cfg_attr(feature = "composite-tz-entry-offline", unsafe(link_section = ".tz_trng_transfer"))]
static mut TRANSFER: Transfer = Transfer {
    descriptor: [0; 3],
    output: [0; 8],
};
const BASE: usize = 0x4c00_0000;

struct Registers;
impl Mailbox for Registers {
    fn read(&mut self, offset: usize) -> u32 {
        unsafe { read_volatile((BASE + offset) as *const u32) }
    }
    fn write(&mut self, offset: usize, value: u32) {
        unsafe { write_volatile((BASE + offset) as *mut u32, value) };
    }
}




pub(super) struct RawSource {
    transaction: TrngTransaction,
    previous: [u8; 32],
    have_previous: bool,
    stopped: bool,
}

impl RawSource {
    pub(super) fn new() -> Self {
        Self {
            transaction: TrngTransaction::new(),
            previous: [0; 32],
            have_previous: false,
            stopped: false,
        }
    }

    fn block(&mut self) -> Result<[u8; 32], u32> {
        if self.stopped {
            return Err(0xda);
        }
        let result = self.block_inner();
        if result.is_err() {
            self.stopped = true;
        }
        result
    }

    fn block_inner(&mut self) -> Result<[u8; 32], u32> {
        let exception: u32;
        unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
        let lease = manekey_mg24::se_command::OWNER
            .acquire_thread(exception)
            .ok_or(0xdau32)?;
        let descriptor = unsafe { addr_of_mut!(TRANSFER.descriptor).cast::<u32>() };
        let output = unsafe { addr_of_mut!(TRANSFER.output).cast::<u32>() };
        unsafe {
            write_volatile(descriptor, output as u32);
            write_volatile(descriptor.add(1), 1); // End of DMA chain.
            write_volatile(descriptor.add(2), 0x2000_0020); // REALIGN | 32 bytes.
            for index in 0..8 {
                write_volatile(output.add(index), 0);
            }
        }
        cortex_m::asm::dsb();
        self.transaction
            .execute(&mut Registers, descriptor as u32, 1_000_000)
            .map_err(|error| 0xd0 + error as u32)?;
        cortex_m::asm::dsb();
        let mut bytes = [0; 32];
        for index in 0..8 {
            let word = unsafe { read_volatile(output.add(index)) };
            bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
            unsafe {
                write_volatile(output.add(index), 0);
            }
        }
        // Completion, response consumption and output erasure were observed.
        // Future SDK commands share this same physical mailbox lease.
        unsafe { lease.complete() };
        if bytes.iter().all(|byte| *byte == 0) || (self.have_previous && bytes == self.previous) {
            bytes.zeroize();
            return Err(0xd9);
        }
        self.previous.copy_from_slice(&bytes);
        self.have_previous = true;
        Ok(bytes)
    }
}

impl Drop for RawSource {
    fn drop(&mut self) {
        self.previous.zeroize();
    }
}

#[cfg(feature = "shared-entropy-probe")]
impl manekey::crypto_service::entropy::EntropySource for RawSource {
    fn fill_entropy(
        &mut self,
        output: &mut [u8],
    ) -> Result<(), manekey::crypto_service::entropy::EntropyError> {
        use manekey::crypto_service::entropy::EntropyError;
        if self.stopped {
            output.zeroize();
            return Err(EntropyError::Unavailable);
        }
        for chunk in output.chunks_mut(32) {
            match self.block() {
                Ok(mut block) => {
                    chunk.copy_from_slice(&block[..chunk.len()]);
                    block.zeroize();
                }
                Err(code) => {
                    output.zeroize();
                    return Err(if code == 0xd9 {
                        EntropyError::HealthCheckFailed
                    } else {
                        EntropyError::Unavailable
                    });
                }
            }
        }
        Ok(())
    }
}
