

use crate::{
    composite_drain::{Drain, DrainIo},
    composite_schedule::Schedule,
    composite_uart::{BackendSession, Error as LinkError},
    composite_uart_pump::{Io, Pump},
};


use manekey::{ctaphid::trusted::TrustedBackend, frontend::apdu::ExternalApduBackend,
    transport::ble::BleFidoError};



















#[inline(always)]
pub(crate) fn uart_drain_diagnostic(flags: u32) {



    let _ = flags;
}

#[inline(always)]
fn uart_diagnostic(stage: u32) {



    let _ = stage;
}

#[derive(Debug)]
pub enum Error<E> {
    Clock(crate::composite_schedule::Error),
    Drain(crate::composite_drain::Error<E>),
    Ble(BleFidoError),
    Notify(u32),
    Cleanup(LinkError),
    Stopped,
}
pub struct BackendRuntime<'a, 'b, B: TrustedBackend, A, I, const N: usize = 512> {
    session: BackendSession<'a, 'b, B, A, N>,
    pump: Pump,
    io: I,
    schedule: Schedule,
    drain: Option<Drain>,
    idle_ticks: u64,
    stopped: bool,
}
pub type Runtime<'a, 'b, F, E, C, B, I, R = manekey::crypto_service::rsa::NoRsa> =
    BackendRuntime<'a, 'b, B, crate::composite_existing::Existing<F, E, C, R>, I>;

impl<'a, 'b, B, A, I, const N: usize> BackendRuntime<'a, 'b, B, A, I, N>
where
    B: TrustedBackend,
    A: ExternalApduBackend,
    I: Io + DrainIo<Error = <I as Io>::Error>,
{





    pub unsafe fn new(
        session: BackendSession<'a, 'b, B, A, N>,
        io: I,
        now: u64,
        minimum: u64,
        heartbeat: u64,
        idle_ticks: u64,
    ) -> Result<Self, Error<<I as Io>::Error>> {
        if idle_ticks == 0 {
            return Err(Error::Stopped);
        }
        let schedule = Schedule::new(now, minimum, heartbeat).map_err(Error::Clock)?;
        Ok(Self {
            session,
            pump: Pump::new(),
            io,
            schedule,
            drain: None,
            idle_ticks,
            stopped: false,
        })
    }
    pub fn ble_event(
        &mut self,
        event: crate::ble_event::NormalizedEvent,
        payload: &[u8],
        handles: crate::ble_gatt::Handles,
    ) -> crate::ble_link::Delivery {
        if self.stopped {
            return crate::ble_link::Delivery::Rejected;
        }
        self.session.ble_event(event, payload, handles)
    }
    #[cfg(feature = "composite-rtos-candidate")]
    pub fn ble_generation(&self) -> u32 {
        self.session.ble_generation()
    }

    pub fn ble_turn(
        &mut self,
        notify: impl FnMut(&[u8]) -> Result<bool, u32>,
    ) -> Result<bool, Error<<I as Io>::Error>> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        match self.session.ble_pump(notify) {
            Ok(value) => Ok(value),
            Err(crate::ble_session::PumpError::Protocol(error)) => {
                self.stopped = true;
                Err(Error::Ble(error))
            }
            Err(crate::ble_session::PumpError::Transmit(error)) => {
                self.stopped = true;
                Err(Error::Notify(error))
            }
        }
    }


    pub fn uart_turn(
        &mut self,
        now: u64,
        read_clock: impl FnOnce() -> u64,
    ) -> Result<bool, Error<<I as Io>::Error>> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        if let Some(drain) = self.drain.as_mut() {
            uart_diagnostic(2);
            match drain.step(now, &mut self.io) {
                Ok(false) => { uart_diagnostic(3); return Ok(false) },
                Ok(true) => match self.pump.resume_after_drain(&mut self.session) {
                    Ok(()) => {
                        self.drain = None;
                        uart_diagnostic(4);
                        return Ok(true);
                    }
                    Err(LinkError::Busy) => {
                        let finished = read_clock();
                        if finished < now {
                            self.stopped = true;
                            return Err(Error::Clock(
                                crate::composite_schedule::Error::ClockRegression,
                            ));
                        }
                        self.drain = Some(
                            Drain::new(finished, self.idle_ticks).map_err(|_| Error::Stopped)?,
                        );
                        return Ok(false);
                    }
                    Err(error) => {
                        self.stopped = true;
                        return Err(Error::Cleanup(error));
                    }
                },
                Err(error) => {
                    self.stopped = true;
                    return Err(Error::Drain(error));
                }
            }
        }
        let due = match self
            .schedule
            .begin_if_due(now, self.pump.needs_service(&mut self.io))
        {
            Ok(value) => value,
            Err(error) => {
                self.stopped = true;
                return Err(Error::Clock(error));
            }
        };
        if !due {
            uart_diagnostic(5);
            return Ok(false);
        }
        uart_diagnostic(6);
        let result = self.pump.step(&mut self.session, &mut self.io);
        let completed = read_clock();
        if let Err(error) = self.schedule.complete(completed) {
            self.stopped = true;
            return Err(Error::Clock(error));
        }
        match result {
            Ok(()) => { uart_diagnostic(7); Ok(true) },
            Err(error) => {
                uart_diagnostic(8);












                let _ = error;
                self.drain =
                    Some(Drain::new(completed, self.idle_ticks).map_err(|_| Error::Stopped)?);
                Ok(false)
            }
        }
    }
}
