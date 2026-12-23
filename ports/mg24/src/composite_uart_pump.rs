

use crate::composite_uart::{BackendSession, Error};
use manekey::transport::interconnect::chunk::FRAME_MAX;

pub trait Link {
    fn receive(&mut self, byte: u8, scratch: &mut [u8; FRAME_MAX]) -> Result<(), Error>;
    fn poll_output(&mut self, output: &mut [u8]) -> Result<usize, Error>;
    fn sent(&mut self) -> Result<(), Error>;
    fn needs_queue_drain(&self) -> bool;
    fn link_fault(&mut self);
    fn drained_after_idle(&mut self) -> Result<(), Error>;
}
impl<T, B, const N: usize> Link for BackendSession<'_, '_, T, B, N>
where
    T: manekey::ctaphid::trusted::TrustedBackend,
    B: manekey::frontend::apdu::ExternalApduBackend,
{
    fn receive(&mut self, byte: u8, scratch: &mut [u8; FRAME_MAX]) -> Result<(), Error> {
        BackendSession::receive(self, byte, scratch)
    }
    fn poll_output(&mut self, output: &mut [u8]) -> Result<usize, Error> {
        BackendSession::poll_output(self, output)
    }
    fn sent(&mut self) -> Result<(), Error> {
        BackendSession::sent(self)
    }
    fn needs_queue_drain(&self) -> bool {
        BackendSession::needs_queue_drain(self)
    }
    fn link_fault(&mut self) {
        BackendSession::link_fault(self)
    }
    fn drained_after_idle(&mut self) -> Result<(), Error> {
        BackendSession::drained_after_idle(self)
    }
}

pub trait Io {
    type Error;

    fn needs_service(&mut self) -> bool;

    fn check_fault(&mut self) -> Result<(), Self::Error>;
    fn read(&mut self) -> Result<Option<u8>, Self::Error>;

    fn write(&mut self, byte: u8) -> Result<bool, Self::Error>;

    fn tx_idle(&mut self) -> Result<bool, Self::Error>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum PumpError<E> {
    Io(E),
    Link(Error),
    Quarantined,
    DrainRequired,
}


pub(crate) fn tx_complete(ever_written: bool, txc: bool) -> bool {
    !ever_written || txc
}


pub struct Pump {
    scratch: [u8; FRAME_MAX],
    output: [u8; FRAME_MAX],
    length: usize,
    offset: usize,
    quarantined: bool,
    drain_required: bool,
}
impl Default for Pump {
    fn default() -> Self {
        Self::new()
    }
}
impl Pump {
    pub const fn new() -> Self {
        Self {
            scratch: [0; FRAME_MAX],
            output: [0; FRAME_MAX],
            length: 0,
            offset: 0,
            quarantined: false,
            drain_required: false,
        }
    }
    pub fn needs_service(&self, io: &mut impl Io) -> bool {
        !self.quarantined && !self.drain_required && (self.length != 0 || io.needs_service())
    }
    pub fn needs_drain(&self) -> bool {
        self.quarantined || self.drain_required
    }
    fn fault(&mut self, link: &mut impl Link) {
        link.link_fault();
        self.scratch.fill(0);
        self.output.fill(0);
        self.length = 0;
        self.offset = 0;
        self.quarantined = true;
    }

    pub fn step<I: Io>(
        &mut self,
        link: &mut impl Link,
        io: &mut I,
    ) -> Result<(), PumpError<I::Error>> {
        if self.quarantined {
            return Err(PumpError::Quarantined);
        }
        if self.drain_required {
            return Err(PumpError::DrainRequired);
        }
        let result = self.step_inner(link, io);
        if matches!(result, Err(PumpError::DrainRequired)) {
            self.drain_required = true;
        } else if result.is_err() {
            self.fault(link);
        }
        result
    }
    fn step_inner<I: Io>(
        &mut self,
        link: &mut impl Link,
        io: &mut I,
    ) -> Result<(), PumpError<I::Error>> {
        io.check_fault().map_err(PumpError::Io)?;
        if link.needs_queue_drain() {
            return Err(PumpError::DrainRequired);
        }
        if self.length != 0 {
            for _ in 0..64 {
                if self.offset == self.length {
                    break;
                }
                if !io.write(self.output[self.offset]).map_err(PumpError::Io)? {
                    return Ok(());
                }
                self.offset += 1;
            }
            if self.offset != self.length || !io.tx_idle().map_err(PumpError::Io)? {
                return Ok(());
            }
            io.check_fault().map_err(PumpError::Io)?;
            link.sent().map_err(PumpError::Link)?;
            self.output.fill(0);
            self.length = 0;
            self.offset = 0;
        }
        if link.needs_queue_drain() {
            return Err(PumpError::DrainRequired);
        }
        self.length = link
            .poll_output(&mut self.output)
            .map_err(PumpError::Link)?;
        if self.length > self.output.len() {
            return Err(PumpError::Link(Error::Protocol));
        }
        if self.length != 0 {
            return Ok(());
        }
        for _ in 0..64 {
            let Some(byte) = io.read().map_err(PumpError::Io)? else {
                break;
            };
            let received = link.receive(byte, &mut self.scratch);
            self.scratch.fill(0);
            received.map_err(PumpError::Link)?;
            if link.needs_queue_drain() {
                return Err(PumpError::DrainRequired);
            }
            self.length = link
                .poll_output(&mut self.output)
                .map_err(PumpError::Link)?;
            if self.length > self.output.len() {
                return Err(PumpError::Link(Error::Protocol));
            }
            if self.length != 0 {
                break;
            }
        }
        Ok(())
    }


    pub fn resume_after_drain(&mut self, link: &mut impl Link) -> Result<(), Error> {
        if self.quarantined || self.drain_required {
            link.drained_after_idle()?;
            self.quarantined = false;
            self.drain_required = false;
        }
        Ok(())
    }
}

#[cfg(all(target_arch = "arm", feature = "composite-irq-candidate"))]
pub mod hardware {
    use super::Io;
    use efr32mg24_hal::pac;
    use manekey_platform_support::uart_rx::Error;






    pub struct Usart0 {
        _exclusive: (),
        ever_written: bool,
    }
    impl Usart0 {




        pub unsafe fn new() -> Self {
            Self { _exclusive: (), ever_written: false }
        }
    }
    impl Io for Usart0 {
        type Error = Error;
        fn needs_service(&mut self) -> bool {
            crate::composite_rx::needs_service()
                || unsafe { &*pac::Usart0S::ptr() }
                    .if_()
                    .read()
                    .rxof()
                    .bit_is_set()
        }
        fn check_fault(&mut self) -> Result<(), Error> {
            if let Some(error) = crate::composite_rx::fault() {
                return Err(error);
            }
            let usart = unsafe { &*pac::Usart0S::ptr() };
            if usart.if_().read().rxof().bit_is_set() {
                return Err(Error::Hardware);
            }
            Ok(())
        }
        fn read(&mut self) -> Result<Option<u8>, Error> {
            crate::composite_rx::pop()
        }
        fn write(&mut self, byte: u8) -> Result<bool, Error> {
            let usart = unsafe { &*pac::Usart0S::ptr() };
            if !usart.status().read().txbl().bit_is_set() {
                return Ok(false);
            }
            unsafe { usart.txdata().write(|w| w.txdata().bits(byte)) };


            self.ever_written = true;
            Ok(true)
        }
        fn tx_idle(&mut self) -> Result<bool, Error> {
            Ok(super::tx_complete(self.ever_written, unsafe { &*pac::Usart0S::ptr() }
                .status()
                .read()
                .txc()
                .bit_is_set()))
        }
    }
    #[cfg(feature = "composite-msc-candidate")]
    impl crate::composite_drain::DrainIo for Usart0 {
        type Error = Error;
        fn tx_stopped(&mut self) -> Result<bool, Error> {

            self.tx_idle()
        }
        fn discard_batch(&mut self) -> Result<bool, Error> {
            Ok(unsafe { crate::composite_rx::discard_batch() })
        }
        fn finish_if_idle(&mut self) -> Result<bool, Error> {
            Ok(unsafe { crate::composite_rx::finish_if_idle() })
        }
    }
}
