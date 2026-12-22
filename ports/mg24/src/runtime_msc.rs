

use crate::msc_worker::{Error, Io, Worker};
use core::ptr::{read_volatile, write_volatile};
use efr32mg24_hal::pac;







const MSC: usize = 0x4003_0000;
struct Registers {
    _peripheral: pac::MscS,
}
impl Io for Registers {
    #[inline(always)]
    fn read_register(&mut self, offset: u32) -> u32 {
        unsafe { read_volatile((MSC + offset as usize) as *const u32) }
    }
    #[inline(always)]
    fn write_register(&mut self, offset: u32, value: u32) {
        unsafe { write_volatile((MSC + offset as usize) as *mut u32, value) };
        unsafe { core::arch::asm!("dsb", options(nostack)) };
    }
    #[inline(always)]
    fn read_word(&mut self, address: u32) -> u32 {
        unsafe { read_volatile(address as *const u32) }
    }
}

pub struct RuntimeMsc<const ITS: bool = false> {
    registers: Registers,
    worker: Worker,
}
impl RuntimeMsc<false> {










    pub unsafe fn new(peripheral: pac::MscS, polls: u32) -> Self {
        Self {
            registers: Registers {
                _peripheral: peripheral,
            },
            worker: Worker::new(polls),
        }
    }
}

impl RuntimeMsc<true> {






    pub unsafe fn its_candidate(peripheral: pac::MscS, polls: u32) -> Self {
        Self {
            registers: Registers {
                _peripheral: peripheral,
            },
            worker: Worker::with_its_candidate(polls),
        }
    }
}

impl<const ITS: bool> RuntimeMsc<ITS> {
    #[inline(always)]
    fn finish<T>(&mut self, result: Result<T, Error>, masked: bool) -> Result<T, Error> {

        if self.registers.read_register(0x1c) & 0x21 != 0 {
            loop {
                core::hint::spin_loop();
            }
        }
        unsafe { core::arch::asm!("dsb", "isb", options(nostack)) };
        if !masked {
            unsafe { core::arch::asm!("cpsie i", options(nostack)) };
        }
        result
    }



    pub unsafe fn erase(&mut self, address: u32) -> Result<(), Error> {
        unsafe { self.erase_admitted(address) }
    }



    #[cfg_attr(feature = "composite-rtos-entry-offline", unsafe(link_section = ".msc_ram_text"))]
    #[cfg_attr(not(feature = "composite-rtos-entry-offline"), unsafe(link_section = ".ram_text"))]
    #[inline(never)]
    unsafe fn erase_admitted(&mut self, address: u32) -> Result<(), Error> {
        let masked: u32;
        unsafe {
            core::arch::asm!("mrs {}, PRIMASK", "cpsid i", out(reg) masked, options(nostack))
        };
        let result = self.worker.erase(&mut self.registers, address);
        self.finish(result, masked & 1 != 0)
    }



    pub unsafe fn program_word(&mut self, address: u32, value: u32) -> Result<(), Error> {
        unsafe { self.program_word_admitted(address, value) }
    }

    #[cfg_attr(feature = "composite-rtos-entry-offline", unsafe(link_section = ".msc_ram_text"))]
    #[cfg_attr(not(feature = "composite-rtos-entry-offline"), unsafe(link_section = ".ram_text"))]
    #[inline(never)]
    unsafe fn program_word_admitted(&mut self, address: u32, value: u32) -> Result<(), Error> {
        let masked: u32;
        unsafe {
            core::arch::asm!("mrs {}, PRIMASK", "cpsid i", out(reg) masked, options(nostack))
        };
        let result = self
            .worker
            .program_word(&mut self.registers, address, value);
        self.finish(result, masked & 1 != 0)
    }



    pub unsafe fn read_word(&mut self, address: u32) -> Result<u32, Error> {
        unsafe { self.read_word_admitted(address) }
    }

    #[cfg_attr(feature = "composite-rtos-entry-offline", unsafe(link_section = ".msc_ram_text"))]
    #[cfg_attr(not(feature = "composite-rtos-entry-offline"), unsafe(link_section = ".ram_text"))]
    #[inline(never)]
    unsafe fn read_word_admitted(&mut self, address: u32) -> Result<u32, Error> {
        let masked: u32;
        unsafe {
            core::arch::asm!("mrs {}, PRIMASK", "cpsid i", out(reg) masked, options(nostack))
        };
        let result = self.worker.read_word(&mut self.registers, address);
        self.finish(result, masked & 1 != 0)
    }







    #[cfg(feature = "media-backend")]
    pub unsafe fn into_quiescent(self) -> Quiescent<ITS> {
        Quiescent(self)
    }
}

#[cfg(feature = "media-backend")]
pub struct Quiescent<const ITS: bool = false>(RuntimeMsc<ITS>);

#[cfg(feature = "media-backend")]
impl<const ITS: bool> Quiescent<ITS> {



    pub fn into_runtime(self) -> RuntimeMsc<ITS> {
        self.0
    }
}

#[cfg(feature = "media-backend")]
impl<const ITS: bool> crate::flash_media::Controller<()> for Quiescent<ITS> {
    const MEDIA_BYTES: usize = if ITS {
        (crate::media_layout::ITS_END - crate::media_layout::MEDIA_START) as usize
    } else {
        (crate::media_layout::MEDIA_END - crate::media_layout::MEDIA_START) as usize
    };
    fn read_word(&mut self, _: &mut (), address: u32) -> Result<u32, Error> {
        unsafe { self.0.read_word(address) }
    }
    fn program_word(&mut self, _: &mut (), address: u32, value: u32) -> Result<(), Error> {
        unsafe { self.0.program_word(address, value) }
    }
    fn erase(&mut self, _: &mut (), address: u32) -> Result<(), Error> {
        unsafe { self.0.erase(address) }
    }
}



#[cfg(feature = "media-backend")]
pub struct Guarded<P, const ITS: bool = false> {
    msc: RuntimeMsc<ITS>,
    platform: P,
}



#[cfg(feature = "composite-msc-candidate")]
pub struct CompositeGuarded<P>(Guarded<P, true>);

#[cfg(feature = "composite-msc-candidate")]
impl<P: crate::storage_access::Platform> CompositeGuarded<P> {





    pub unsafe fn from_peripheral(peripheral: pac::MscS, polls: u32, platform: P) -> Self {
        Self(Guarded {
            msc: RuntimeMsc {
                registers: Registers { _peripheral: peripheral },
                worker: Worker::with_composite_candidate(polls),
            },
            platform,
        })
    }
}

#[cfg(feature = "composite-msc-candidate")]
impl<P: crate::storage_access::Platform> crate::flash_media::Controller<()> for CompositeGuarded<P> {
    const MEDIA_BYTES: usize = (crate::composite_layout::END - crate::media_layout::MEDIA_START) as usize;
    fn read_word(&mut self, io: &mut (), address: u32) -> Result<u32, Error> {
        crate::flash_media::Controller::read_word(&mut self.0, io, address)
    }
    fn program_word(&mut self, io: &mut (), address: u32, value: u32) -> Result<(), Error> {
        crate::flash_media::Controller::program_word(&mut self.0, io, address, value)
    }
    fn erase(&mut self, io: &mut (), address: u32) -> Result<(), Error> {
        crate::flash_media::Controller::erase(&mut self.0, io, address)
    }
}

#[cfg(feature = "media-backend")]
impl<P: crate::storage_access::Platform, const ITS: bool> Guarded<P, ITS> {














    pub unsafe fn from_peripheral(peripheral: pac::MscS, polls: u32, platform: P) -> Self {
        Self {
            msc: RuntimeMsc {
                registers: Registers {
                    _peripheral: peripheral,
                },
                worker: if ITS {
                    Worker::with_its_candidate(polls)
                } else {
                    Worker::new(polls)
                },
            },
            platform,
        }
    }







    pub unsafe fn new(msc: RuntimeMsc<ITS>, platform: P) -> Self {
        Self { msc, platform }
    }



    pub fn into_parts(self) -> (RuntimeMsc<ITS>, P) {
        (self.msc, self.platform)
    }
}

#[cfg(feature = "media-backend")]
impl<P: crate::storage_access::Platform, const ITS: bool> crate::flash_media::Controller<()>
    for Guarded<P, ITS>
{
    const MEDIA_BYTES: usize = <Quiescent<ITS> as crate::flash_media::Controller<()>>::MEDIA_BYTES;

    fn read_word(&mut self, _: &mut (), address: u32) -> Result<u32, Error> {
        let msc = &mut self.msc;


        unsafe {
            crate::storage_access::with_read(&crate::se_command::OWNER, &mut self.platform, || {
                msc.read_word_admitted(address)
            })
        }
        .map_err(|_| Error::Busy)?
    }
    fn program_word(&mut self, _: &mut (), address: u32, value: u32) -> Result<(), Error> {
        let msc = &mut self.msc;

        unsafe {
            crate::storage_access::with_access(
                &crate::se_command::OWNER,
                &mut self.platform,
                || msc.program_word_admitted(address, value),
            )
        }
        .map_err(|_| Error::Busy)?
    }
    fn erase(&mut self, _: &mut (), address: u32) -> Result<(), Error> {
        let msc = &mut self.msc;

        unsafe {
            crate::storage_access::with_access(
                &crate::se_command::OWNER,
                &mut self.platform,
                || msc.erase_admitted(address),
            )
        }
        .map_err(|_| Error::Busy)?
    }
}


#[cfg(all(feature = "media-backend", feature = "composite-tz-owner-offline"))]
pub struct TzGuarded<P, R, F, const ITS: bool> {
    msc: RuntimeMsc<ITS>,
    platform: P,
    fence: crate::dma_fence::TzFlashFenceCandidate,
    registers: R,
    fail_stop: F,
}

#[cfg(all(feature = "media-backend", feature = "composite-tz-owner-offline"))]
impl<P: crate::composite_tz_run::SecureStoragePlatform, R, F, const ITS: bool>
    TzGuarded<P, R, F, ITS>
{





    pub unsafe fn new(msc: RuntimeMsc<ITS>, platform: P, registers: R, fail_stop: F) -> Self {
        Self {
            msc,
            platform,
            fence: crate::dma_fence::TzFlashFenceCandidate::new(),
            registers,
            fail_stop,
        }
    }
}

#[cfg(all(feature = "media-backend", feature = "composite-tz-owner-offline"))]
impl<P, R, F, const ITS: bool> crate::flash_media::Controller<()> for TzGuarded<P, R, F, ITS>
where
    P: crate::composite_tz_run::SecureStoragePlatform,
    R: crate::dma_fence::Registers,
    F: FnMut(crate::dma_fence::Error),
{
    const MEDIA_BYTES: usize = <Quiescent<ITS> as crate::flash_media::Controller<()>>::MEDIA_BYTES;

    fn read_word(&mut self, _: &mut (), address: u32) -> Result<u32, Error> {
        let msc = &mut self.msc;
        unsafe {
            crate::storage_access::with_read(&crate::se_command::OWNER, &mut self.platform, || {
                msc.read_word_admitted(address)
            })
        }
        .map_err(|_| Error::Busy)?
    }

    fn program_word(&mut self, _: &mut (), address: u32, value: u32) -> Result<(), Error> {



        {
        let msc = &mut self.msc;
        let fail_stop = &mut self.fail_stop;
        unsafe {
            crate::storage_access::with_tz_access(
                &crate::se_command::OWNER,
                &mut self.platform,
                &mut self.fence,
                &mut self.registers,
                || msc.program_word_admitted(address, value),
                |error| fail_stop(error),
            )
        }
        .map_err(|_| Error::Busy)?
        }
    }

    fn erase(&mut self, _: &mut (), address: u32) -> Result<(), Error> {



        {
        let msc = &mut self.msc;
        let fail_stop = &mut self.fail_stop;
        unsafe {
            crate::storage_access::with_tz_access(
                &crate::se_command::OWNER,
                &mut self.platform,
                &mut self.fence,
                &mut self.registers,
                || msc.erase_admitted(address),
                |error| fail_stop(error),
            )
        }
        .map_err(|_| Error::Busy)?
        }
    }
}


#[cfg(all(feature = "composite-msc-candidate", feature = "composite-tz-owner-offline"))]
pub struct TzCompositeGuarded<P, R, F>(TzGuarded<P, R, F, true>);

#[cfg(all(feature = "composite-msc-candidate", feature = "composite-tz-owner-offline"))]
impl<P: crate::composite_tz_run::SecureStoragePlatform, R, F> TzCompositeGuarded<P, R, F> {




    pub unsafe fn from_peripheral(
        peripheral: pac::MscS,
        polls: u32,
        platform: P,
        registers: R,
        fail_stop: F,
    ) -> Self {
        let msc = RuntimeMsc {
            registers: Registers { _peripheral: peripheral },
            worker: Worker::with_composite_candidate(polls),
        };
        Self(unsafe { TzGuarded::new(msc, platform, registers, fail_stop) })
    }
}

#[cfg(all(feature = "composite-msc-candidate", feature = "composite-tz-owner-offline"))]
impl<P, R, F> crate::flash_media::Controller<()> for TzCompositeGuarded<P, R, F>
where
    P: crate::composite_tz_run::SecureStoragePlatform,
    R: crate::dma_fence::Registers,
    F: FnMut(crate::dma_fence::Error),
{
    const MEDIA_BYTES: usize =
        (crate::composite_layout::END - crate::media_layout::MEDIA_START) as usize;

    fn read_word(&mut self, io: &mut (), address: u32) -> Result<u32, Error> {
        crate::flash_media::Controller::read_word(&mut self.0, io, address)
    }
    fn program_word(&mut self, io: &mut (), address: u32, value: u32) -> Result<(), Error> {
        crate::flash_media::Controller::program_word(&mut self.0, io, address, value)
    }
    fn erase(&mut self, io: &mut (), address: u32) -> Result<(), Error> {
        crate::flash_media::Controller::erase(&mut self.0, io, address)
    }
}



#[cfg(all(feature = "composite-msc-candidate", feature = "composite-tz-owner-offline"))]
pub struct TzRelocatedGuarded<P, R, F>(TzGuarded<P, R, F, true>);

#[cfg(all(feature = "composite-msc-candidate", feature = "composite-tz-owner-offline"))]
impl<P: crate::composite_tz_run::SecureStoragePlatform, R, F> TzRelocatedGuarded<P, R, F> {




    pub unsafe fn from_peripheral(
        peripheral: pac::MscS,
        polls: u32,
        platform: P,
        registers: R,
        fail_stop: F,
    ) -> Self {
        let msc = RuntimeMsc {
            registers: Registers { _peripheral: peripheral },
            worker: Worker::with_relocated_candidate(polls),
        };
        Self(TzGuarded { msc, platform, registers, fail_stop,
            fence: crate::dma_fence::TzFlashFenceCandidate::new_relocated() })
    }
}

#[cfg(all(feature = "composite-msc-candidate", feature = "composite-tz-owner-offline"))]
impl<P, R, F> crate::flash_media::Controller<()> for TzRelocatedGuarded<P, R, F>
where
    P: crate::composite_tz_run::SecureStoragePlatform,
    R: crate::dma_fence::Registers,
    F: FnMut(crate::dma_fence::Error),
{
    const MEDIA_BASE: u32 = 0x0807_0000;
    const MEDIA_BYTES: usize =
        (crate::composite_layout::END - crate::media_layout::MEDIA_START) as usize;

    fn read_word(&mut self, io: &mut (), address: u32) -> Result<u32, Error> {
        crate::flash_media::Controller::read_word(&mut self.0, io, address)
    }
    fn program_word(&mut self, io: &mut (), address: u32, value: u32) -> Result<(), Error> {
        crate::flash_media::Controller::program_word(&mut self.0, io, address, value)
    }
    fn erase(&mut self, io: &mut (), address: u32) -> Result<(), Error> {
        crate::flash_media::Controller::erase(&mut self.0, io, address)
    }
}
