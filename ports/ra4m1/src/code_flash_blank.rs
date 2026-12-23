



//! vendor/renesas-sce5/LICENSE.md). The caller must exclude every FCU owner,

use manekey::application::ObjectError;
use manekey_platform_support::object_media::{Flash, blank_normalized::BlankCheck};
#[cfg(any(
    feature = "piv-ecc-ap-only-bootstrap-link-only",
    feature = "openpgp-ecc-ap-only-bootstrap-link-only",
    feature = "mpu-card-piv-mutation-link-only",
    feature = "mpu-card-openpgp-mutation-link-only"
))]
extern crate alloc;

#[cfg(all(
    feature = "fido-product",
    not(feature = "ap-existing-core-experimental")
))]
compile_error!("unqualified Code Flash blank check is link-only");
#[cfg(all(
    feature = "ap-existing-core-experimental",
    feature = "code-flash-mutation-link-only"
))]
compile_error!("the product experiment must not enable Code Flash mutation");

const MEDIA_START: u32 = super::PIV_START as u32;
const MEDIA_END: u32 = super::CODE_END as u32;
const FACI: usize = 0x407e_c000;

pub struct CodeFlash<const N: usize> {
    #[cfg(any(
        feature = "piv-ecc-ap-only-bootstrap-link-only",
        feature = "openpgp-ecc-ap-only-bootstrap-link-only",
        feature = "mpu-card-piv-mutation-link-only",
        feature = "mpu-card-openpgp-mutation-link-only"
    ))]
    // Keep the proof at a stable address while snapshot owners move; moving
    // the full bitmap repeatedly overflows the RA4M1 startup stack.
    proof: alloc::boxed::Box<core::cell::RefCell<EraseProof>>,
    #[cfg(all(
        not(any(
            feature = "piv-ecc-ap-only-bootstrap-link-only",
            feature = "openpgp-ecc-ap-only-bootstrap-link-only",
            feature = "mpu-card-piv-mutation-link-only",
            feature = "mpu-card-openpgp-mutation-link-only"
        )),
        any(
            feature = "code-flash-mutation-link-only",
            feature = "composite-mutation-link-only",
            feature = "piv-mutation-link-only",
            feature = "mpu-card-piv-mutation-link-only",
            feature = "mpu-card-openpgp-mutation-link-only",
            feature = "openpgp-mutation-link-only"
        )
    ))]
    proof: core::cell::RefCell<EraseProof>,
}
#[cfg(any(
    feature = "code-flash-mutation-link-only",
    feature = "composite-mutation-link-only",
    feature = "piv-mutation-link-only",
    feature = "mpu-card-piv-mutation-link-only",
    feature = "mpu-card-openpgp-mutation-link-only",
    feature = "openpgp-mutation-link-only"
))]
struct EraseProof {
    sectors: u8,
    programmed: [u32; 64],
}
impl<const N: usize> CodeFlash<N> {
    const START: u32 = if N == 4096 {
        super::PIV_START as u32
    } else {
        super::OPENPGP_START as u32
    };
    const END: u32 = if N == 4096 {
        super::OPENPGP_START as u32
    } else {
        MEDIA_END
    };

    pub unsafe fn new() -> Self {
        assert!(N == 4096 || N == 8192);
        Self {
            #[cfg(any(
                feature = "piv-ecc-ap-only-bootstrap-link-only",
                feature = "openpgp-ecc-ap-only-bootstrap-link-only",
                feature = "mpu-card-piv-mutation-link-only",
                feature = "mpu-card-openpgp-mutation-link-only"
            ))]
            proof: alloc::boxed::Box::new(core::cell::RefCell::new(EraseProof {
                sectors: 0,
                programmed: [0; 64],
            })),
            #[cfg(all(
                not(any(
                    feature = "piv-ecc-ap-only-bootstrap-link-only",
                    feature = "openpgp-ecc-ap-only-bootstrap-link-only",
                    feature = "mpu-card-piv-mutation-link-only",
                    feature = "mpu-card-openpgp-mutation-link-only"
                )),
                any(
                    feature = "code-flash-mutation-link-only",
                    feature = "composite-mutation-link-only",
                    feature = "piv-mutation-link-only",
                    feature = "mpu-card-piv-mutation-link-only",
                    feature = "mpu-card-openpgp-mutation-link-only",
                    feature = "openpgp-mutation-link-only"
                )
            ))]
            proof: core::cell::RefCell::new(EraseProof {
                sectors: 0,
                programmed: [0; 64],
            }),
        }
    }

    fn check_environment(&self) -> Result<(), ObjectError> {
        macro_rules! reject_if {
            ($condition:expr, $message:expr) => {
                if $condition {
                    #[cfg(feature = "ap-only-startup-diagnostics")]
                    crate::sci2::Sci2.write($message);
                    return Err(ObjectError::Io);
                }
            };
        }
        reject_if!(
            cortex_m::peripheral::SCB::vect_active()
                != cortex_m::peripheral::scb::VectActive::ThreadMode,
            b"FCU reject: exception\r\n"
        );
        reject_if!(
            cortex_m::register::primask::read().is_active(),
            b"FCU reject: primask\r\n"
        );
        reject_if!(
            ra_hal::clock::clock_status().system.to_Hz() != 48_000_000,
            b"FCU reject: system clock\r\n"
        );
        reject_if!(
            ra_hal::clock::clock_status().flash.to_Hz() != 24_000_000,
            b"FCU reject: flash clock\r\n"
        );
        reject_if!(
            ra_hal::pac::SYSTEM.opccr().read().0 & 0x17 != 0,
            b"FCU reject: operating mode\r\n"
        );
        reject_if!(
            unsafe { core::ptr::read_volatile((FACI + 0x3fb2) as *const u16) } != 0,
            b"FCU reject: entry mode\r\n"
        );
        reject_if!(
            unsafe { core::ptr::read_volatile((FACI + 0x1d8) as *const u32) } & 0x3f != 23,
            b"FCU reject: frequency register\r\n"
        );
        Ok(())
    }

    fn command(&self, address: u32, command: u32, low: u32, high: u32) -> Result<u32, ObjectError> {
        #[cfg(feature = "ap-existing-core-experimental")]
        let _lease = crate::data_flash::try_fcu_lease().ok_or_else(|| {


            ObjectError::Denied
        })?;
        let result = cortex_m::interrupt::free(|_| {
            self.check_environment()?;
            // The check and the complete P/E operation share the same IRQ mask.
            Ok::<_, ObjectError>(unsafe { ra4m1_code_blank_ram(address, command, low, high) })
        })?;
        if result >= 2 {


            Err(ObjectError::Io)
        } else {
            Ok(result)
        }
    }
}
impl<const N: usize> Flash for CodeFlash<N> {
    const WRITE_SIZE: usize = 8;
    const ERASE_SIZE: usize = 2048;
    fn capacity(&self) -> usize {
        Self::END as usize
    }
    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        #[cfg(feature = "ap-existing-core-experimental")]
        let _lease = crate::data_flash::try_fcu_lease().ok_or(ObjectError::Denied)?;
        let length = u32::try_from(out.len()).map_err(|_| ObjectError::Io)?;
        let end = offset.checked_add(length).ok_or(ObjectError::Io)?;
        if offset < Self::START
            || end > Self::END
            || unsafe { core::ptr::read_volatile((FACI + 0x3fb2) as *const u16) } != 0
        {
            return Err(ObjectError::Io);
        }
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = unsafe { core::ptr::read_volatile((offset as usize + i) as *const u8) };
        }
        Ok(())
    }
    #[cfg(not(any(
        feature = "code-flash-mutation-link-only",
        feature = "composite-mutation-link-only",
        feature = "piv-mutation-link-only",
        feature = "mpu-card-piv-mutation-link-only",
        feature = "mpu-card-openpgp-mutation-link-only",
        feature = "openpgp-mutation-link-only"
    )))]
    fn erase(&self, _: u32, _: u32) -> Result<(), ObjectError> {
        Err(ObjectError::Denied)
    }
    #[cfg(any(
        feature = "code-flash-mutation-link-only",
        feature = "composite-mutation-link-only",
        feature = "piv-mutation-link-only",
        feature = "mpu-card-piv-mutation-link-only",
        feature = "mpu-card-openpgp-mutation-link-only",
        feature = "openpgp-mutation-link-only"
    ))]
    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        if start < Self::START
            || start >= end
            || end > Self::END
            || start % 2048 != 0
            || end % 2048 != 0
        {
            return Err(ObjectError::Io);
        }
        let mut proof = self
            .proof
            .try_borrow_mut()
            .map_err(|_| ObjectError::Denied)?;
        for sector in (start..end).step_by(2048) {
            let sector_index = ((sector - Self::START) / 2048) as usize;
            proof.sectors &= !(1 << sector_index);
            self.command(sector, 0x84, 0, 0)?;
            for unit in (sector..sector + 2048).step_by(8) {
                if !self.is_blank_unit(unit)? {
                    return Err(ObjectError::Io);
                }
            }
            proof.programmed[sector_index * 8..sector_index * 8 + 8].fill(0);
            proof.sectors |= 1 << sector_index;
        }
        Ok(())
    }
    #[cfg(not(any(
        feature = "code-flash-mutation-link-only",
        feature = "composite-mutation-link-only",
        feature = "piv-mutation-link-only",
        feature = "mpu-card-piv-mutation-link-only",
        feature = "mpu-card-openpgp-mutation-link-only",
        feature = "openpgp-mutation-link-only"
    )))]
    fn program(&self, _: u32, _: &[u8]) -> Result<(), ObjectError> {
        Err(ObjectError::Denied)
    }
    #[cfg(any(
        feature = "code-flash-mutation-link-only",
        feature = "composite-mutation-link-only",
        feature = "piv-mutation-link-only",
        feature = "mpu-card-piv-mutation-link-only",
        feature = "mpu-card-openpgp-mutation-link-only",
        feature = "openpgp-mutation-link-only"
    ))]
    fn program(&self, start: u32, bytes: &[u8]) -> Result<(), ObjectError> {
        let length = u32::try_from(bytes.len()).map_err(|_| ObjectError::Io)?;
        let end = start.checked_add(length).ok_or(ObjectError::Io)?;
        if start < Self::START
            || end > Self::END
            || start % 8 != 0
            || bytes.is_empty()
            || bytes.len() % 8 != 0
        {
            return Err(ObjectError::Io);
        }
        let mut proof = self
            .proof
            .try_borrow_mut()
            .map_err(|_| ObjectError::Denied)?;
        for offset in (start..end).step_by(8) {
            let unit_index = ((offset - Self::START) / 8) as usize;
            let sector_index = unit_index / 256;
            if proof.sectors & (1 << sector_index) == 0
                || proof.programmed[unit_index / 32] & (1 << (unit_index % 32)) != 0
            {
                return Err(ObjectError::Denied);
            }
            if !self.is_blank_unit(offset)? {
                return Err(ObjectError::Denied);
            }
        }
        for (index, unit) in bytes.chunks_exact(8).enumerate() {
            if unit.iter().all(|byte| *byte == 0xff) {
                continue;
            }
            let offset = start + (index * 8) as u32;
            let unit_index = ((offset - Self::START) / 8) as usize;
            let low = u32::from_le_bytes(unit[..4].try_into().map_err(|_| ObjectError::Io)?);
            let high = u32::from_le_bytes(unit[4..].try_into().map_err(|_| ObjectError::Io)?);
            // Mark before command: a timeout or reset must never permit a retry.
            proof.programmed[unit_index / 32] |= 1 << (unit_index % 32);
            self.command(offset, 0x81, low, high)?;
            let mut verified = [0; 8];
            self.read(offset, &mut verified)?;
            if verified != unit {
                return Err(ObjectError::Io);
            }
        }
        Ok(())
    }
    fn replace(&self, _: u32, _: &[u8]) -> Result<(), ObjectError> {
        Err(ObjectError::Denied)
    }
}
impl<const N: usize> BlankCheck for CodeFlash<N> {
    fn is_blank_unit(&self, offset: u32) -> Result<bool, ObjectError> {
        if offset < Self::START
            || offset % 8 != 0
            || offset.checked_add(8).is_none_or(|end| end > Self::END)
        {
            return Err(ObjectError::Io);
        }
        let result = self.command(offset, 0x83, 0, 0)?;
        match result {
            0 => Ok(true),
            1 => Ok(false),
            _ => Err(ObjectError::Io),
        }
    }
}

// This complete call graph must execute from initialized SRAM until FENTRYR is
// read mode. On failed recovery it deliberately stays in SRAM with IRQs masked.
#[unsafe(no_mangle)]
#[cfg_attr(
    feature = "mpu-card-only-link-only",
    unsafe(link_section = ".mpu_ram_flash")
)]
#[cfg_attr(
    not(feature = "mpu-card-only-link-only"),
    unsafe(link_section = ".data.ramfunc.ra4_code_blank")
)]
#[inline(never)]
pub unsafe extern "C" fn ra4m1_code_blank_ram(
    address: u32,
    command: u32,
    low: u32,
    high: u32,
) -> u32 {
    unsafe {
        let primask: u32;
        let ipsr: u32;
        core::arch::asm!("mrs {0}, PRIMASK", out(reg) primask, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mrs {0}, IPSR", out(reg) ipsr, options(nomem, nostack, preserves_flags));
        if primask & 1 == 0 || ipsr != 0 || address < MEDIA_START || address >= MEDIA_END {
            return 2;
        }
        #[cfg(not(any(
            feature = "code-flash-mutation-link-only",
            feature = "composite-mutation-link-only",
            feature = "piv-mutation-link-only",
            feature = "mpu-card-piv-mutation-link-only",
            feature = "mpu-card-openpgp-mutation-link-only",
            feature = "openpgp-mutation-link-only"
        )))]
        if command != 0x83 {
            return 2;
        }
        #[cfg(any(
            feature = "code-flash-mutation-link-only",
            feature = "composite-mutation-link-only",
            feature = "piv-mutation-link-only",
            feature = "mpu-card-piv-mutation-link-only",
            feature = "mpu-card-openpgp-mutation-link-only",
            feature = "openpgp-mutation-link-only"
        ))]
        if command != 0x83 && command != 0x81 && command != 0x84 {
            return 2;
        }
        if (command == 0x84 && (address & 2047 != 0 || address > MEDIA_END - 2048))
            || (command != 0x84 && (address & 7 != 0 || address > MEDIA_END - 8))
        {
            return 2;
        }
        if core::ptr::read_volatile((FACI + 0x3fb2) as *const u16) != 0
            || core::ptr::read_volatile((FACI + 0x1d8) as *const u32) & 0x3f != 23
        {
            return 2;
        }
        let r8 = |offset: usize| (FACI + offset) as *mut u8;
        let r16 = |offset: usize| (FACI + offset) as *mut u16;
        let r32 = |offset: usize| (FACI + offset) as *mut u32;
        let set_mode = |value: u8| {
            core::ptr::write_volatile(r32(0x180), 0xa5);
            core::ptr::write_volatile(r8(0x100), value);
            core::ptr::write_volatile(r8(0x100), !value);
            core::ptr::write_volatile(r8(0x100), value);
            let _ = core::ptr::read_volatile(r8(0x100));
        };
        macro_rules! delay {
            () => {
                core::arch::asm!(
                    "movw r0, #2000",
                    "2:",
                    "nop",
                    "subs r0, r0, #1",
                    "bne 2b",
                    out("r0") _,
                    options(nomem, nostack),
                )
            };
        }
        let prefetch = core::ptr::read_volatile(r8(0x3fc8));
        core::ptr::write_volatile(r8(0x3fc8), 0);
        core::ptr::write_volatile(r16(0x3fb2), 0xaa01);
        set_mode(0x12);
        delay!();
        set_mode(0x92);
        set_mode(0x82);
        delay!();
        core::ptr::write_volatile(r8(0x104), 0);
        core::ptr::write_volatile(r16(0x110), (address >> 16) as u16);
        core::ptr::write_volatile(r16(0x108), address as u16);
        let end = address.wrapping_add(if command == 0x84 { 2047 } else { 7 });
        core::ptr::write_volatile(r32(0x120), end >> 16);
        core::ptr::write_volatile(r16(0x118), end as u16);
        #[cfg(any(
            feature = "code-flash-mutation-link-only",
            feature = "composite-mutation-link-only",
            feature = "piv-mutation-link-only",
            feature = "mpu-card-piv-mutation-link-only",
            feature = "mpu-card-openpgp-mutation-link-only",
            feature = "openpgp-mutation-link-only"
        ))]
        if command == 0x81 {
            core::ptr::write_volatile(r16(0x130), low as u16);
            core::ptr::write_volatile(r16(0x138), (low >> 16) as u16);
            core::ptr::write_volatile(r16(0x140), high as u16);
            core::ptr::write_volatile(r16(0x144), (high >> 16) as u16);
        }
        #[cfg(not(any(
            feature = "code-flash-mutation-link-only",
            feature = "composite-mutation-link-only",
            feature = "piv-mutation-link-only",
            feature = "mpu-card-piv-mutation-link-only",
            feature = "mpu-card-openpgp-mutation-link-only",
            feature = "openpgp-mutation-link-only"
        )))]
        let _ = (low, high);
        core::ptr::write_volatile(r8(0x114), command as u8);
        let mut n = 50_000_000u32;
        while n != 0 && core::ptr::read_volatile(r32(0x12c)) & 0x40 == 0 {
            n = n.wrapping_sub(1);
        }
        let mut failed = n == 0;
        if !failed {
            core::ptr::write_volatile(r8(0x114), 0);
            n = 50_000_000;
            while n != 0 && core::ptr::read_volatile(r32(0x12c)) & 0x40 != 0 {
                n = n.wrapping_sub(1);
            }
            let error_mask = if command == 0x81 {
                0x12
            } else if command == 0x84 {
                0x11
            } else {
                0x10
            };
            failed = n == 0 || core::ptr::read_volatile(r32(0x1f0)) & error_mask != 0;
        }
        let blank =
            !failed && (command != 0x83 || core::ptr::read_volatile(r32(0x128)) & 0x08 == 0);
        if failed {
            core::ptr::write_volatile(r32(0x124), 1);
            core::ptr::write_volatile(r32(0x124), 0);
        }
        set_mode(0x92);
        delay!();
        set_mode(0x12);
        set_mode(0x08);
        delay!();
        core::ptr::write_volatile(r16(0x3fb2), 0xaa00);
        n = 2_000_000;
        while n != 0 && core::ptr::read_volatile(r16(0x3fb2)) != 0 {
            n = n.wrapping_sub(1);
        }
        if n == 0 {
            loop {
                core::arch::asm!("wfi", options(nomem, nostack, preserves_flags));
            }
        }
        core::ptr::write_volatile(r8(0x3fc8), prefetch);
        if failed {
            2
        } else if blank {
            0
        } else {
            1
        }
    }
}
