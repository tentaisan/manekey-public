

use crate::{
    ble_session::Staged,
    composite_uart::Session,
    composite_uart_pump::{Io, Pump, PumpError},
    radio_pause::{Control, Error as ScopeError},
    sdk_storage::Executor,
};
use manekey::{
    authorization::AuthorizationClock, crypto_service::entropy::EntropySource,
    ctaphid::trusted::TrustedBackend, transport::ble::BleFidoError,
};
use manekey_platform_support::object_media::Flash;

#[derive(Debug)]
pub enum Error<E> {
    Scope(ScopeError),
    Uart(PumpError<E>),
    Ble(BleFidoError),
}








pub unsafe fn ble_stage<'a, F, E, C, B, R, T, Done>(
    executor: &Executor<'_, R, T, Done>,
    session: &'a mut Session<'_, '_, F, E, C, B>,
) -> Result<Staged<'a, { crate::ble_session::COMPOSITE_FRAGMENTS }>, Error<core::convert::Infallible>>
where
    F: Flash + Clone,
    E: EntropySource,
    C: AuthorizationClock,
    B: TrustedBackend,
    R: Control,
    T: Fn() -> u32,
    Done: FnMut() -> bool,
{
    match unsafe { executor.run(|| session.ble_stage()) } {
        Ok(Ok(staged)) => Ok(staged),
        Ok(Err(error)) => Err(Error::Ble(error)),
        Err(error) => Err(Error::Scope(error)),
    }
}








pub unsafe fn uart_turn<F, E, C, B, R, T, Done, I>(
    executor: &Executor<'_, R, T, Done>,
    session: &mut Session<'_, '_, F, E, C, B>,
    pump: &mut Pump,
    io: &mut I,
) -> Result<(), Error<I::Error>>
where
    F: Flash + Clone,
    E: EntropySource,
    C: AuthorizationClock,
    B: TrustedBackend,
    R: Control,
    T: Fn() -> u32,
    Done: FnMut() -> bool,
    I: Io,
{
    match unsafe { executor.run(|| pump.step(session, io)) } {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(Error::Uart(error)),
        Err(error) => Err(Error::Scope(error)),
    }
}

#[derive(Debug)]
pub enum RuntimeError<E> {
    Scope(ScopeError),
    Uart(PumpError<E>),
    Ble(BleFidoError),
    Notify(u32),
    Internal,
    Stopped,
}
#[derive(Debug)]
pub enum ScheduledError<E> {
    Clock(crate::composite_schedule::Error),
    Runtime(RuntimeError<E>),
}
#[derive(Debug, PartialEq, Eq)]
pub enum ResumeError {
    Scope(ScopeError),
    Link(crate::composite_uart::Error),
    Stopped,
}
#[derive(Debug)]
pub enum DrainError<E> {
    Drain(crate::composite_drain::Error<E>),
    Resume(ResumeError),
    NotRequired,
}
#[derive(Debug)]
pub enum AutomaticError<E> {
    InvalidIdle,
    Turn(ScheduledError<E>),
    Drain(DrainError<E>),
}



pub struct Runtime<'a, 'b, 'c, F, E, C, B: TrustedBackend, R: Control, T, Done, I> {
    executor: &'a Executor<'a, R, T, Done>,
    session: Session<'b, 'c, F, E, C, B>,
    pump: Pump,
    io: I,
    stopped: bool,
}
impl<'a, 'b, 'c, F, E, C, B, R, T, Done, I> Runtime<'a, 'b, 'c, F, E, C, B, R, T, Done, I>
where
    F: Flash + Clone,
    E: EntropySource,
    C: AuthorizationClock,
    B: TrustedBackend,
    R: Control,
    T: Fn() -> u32,
    Done: FnMut() -> bool,
    I: Io,
{
    pub fn new(
        executor: &'a Executor<'a, R, T, Done>,
        session: Session<'b, 'c, F, E, C, B>,
        io: I,
    ) -> Self {
        Self {
            executor,
            session,
            pump: Pump::new(),
            io,
            stopped: false,
        }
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



    pub fn uart_needs_service(&mut self) -> bool {
        !self.stopped && self.pump.needs_service(&mut self.io)
    }



    pub unsafe fn ble_turn(
        &mut self,
        notify: impl FnMut(&[u8]) -> Result<bool, u32>,
    ) -> Result<bool, RuntimeError<I::Error>> {
        if self.stopped {
            return Err(RuntimeError::Stopped);
        }
        let staged = match unsafe { ble_stage(self.executor, &mut self.session) } {
            Ok(staged) => staged,
            Err(Error::Scope(error)) => {
                self.stopped = true;
                return Err(RuntimeError::Scope(error));
            }
            Err(Error::Ble(error)) => {
                self.stopped = true;
                return Err(RuntimeError::Ble(error));
            }
            Err(Error::Uart(_)) => {
                self.stopped = true;
                return Err(RuntimeError::Internal);
            }
        };
        match staged.flush(notify) {
            Ok(done) => Ok(done),
            Err(error) => {
                self.stopped = true;
                Err(RuntimeError::Notify(error))
            }
        }
    }



    pub unsafe fn uart_turn(&mut self) -> Result<(), RuntimeError<I::Error>> {
        if self.stopped {
            return Err(RuntimeError::Stopped);
        }
        match unsafe {
            uart_turn(
                self.executor,
                &mut self.session,
                &mut self.pump,
                &mut self.io,
            )
        } {
            Ok(()) => Ok(()),
            Err(Error::Scope(error)) => {
                self.stopped = true;
                Err(RuntimeError::Scope(error))
            }
            Err(Error::Uart(error)) => Err(RuntimeError::Uart(error)),
            Err(Error::Ble(error)) => {
                self.stopped = true;
                Err(RuntimeError::Ble(error))
            }
        }
    }






    pub unsafe fn scheduled_uart_turn(
        &mut self,
        schedule: &mut crate::composite_schedule::Schedule,
        now: u64,
        read_clock: impl FnOnce() -> u64,
    ) -> Result<bool, ScheduledError<I::Error>> {
        if self.stopped {
            return Err(ScheduledError::Runtime(RuntimeError::Stopped));
        }
        let ready = self.uart_needs_service();
        let due = match schedule.begin_if_due(now, ready) {
            Ok(due) => due,
            Err(error) => {
                self.stopped = true;
                return Err(ScheduledError::Clock(error));
            }
        };
        if !due {
            return Ok(false);
        }
        let result = unsafe { self.uart_turn() };

        if matches!(
            result,
            Err(RuntimeError::Scope(_)) | Err(RuntimeError::Stopped)
        ) {
            return result.map(|_| true).map_err(ScheduledError::Runtime);
        }
        if let Err(error) = schedule.complete(read_clock()) {
            self.stopped = true;
            return Err(ScheduledError::Clock(error));
        }
        result.map(|_| true).map_err(ScheduledError::Runtime)
    }



    pub unsafe fn uart_resume_after_drain(&mut self) -> Result<(), ResumeError> {
        if self.stopped {
            return Err(ResumeError::Stopped);
        }
        match unsafe {
            self.executor
                .run(|| self.pump.resume_after_drain(&mut self.session))
        } {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(ResumeError::Link(error)),
            Err(error) => {
                self.stopped = true;
                Err(ResumeError::Scope(error))
            }
        }
    }








    pub unsafe fn uart_drain_step(
        &mut self,
        drain: &mut crate::composite_drain::Drain,
        now: u64,
    ) -> Result<bool, DrainError<<I as Io>::Error>>
    where
        I: crate::composite_drain::DrainIo<Error = <I as Io>::Error>,
    {
        if self.stopped {
            return Err(DrainError::Resume(ResumeError::Stopped));
        }
        if !self.pump.needs_drain() {
            return Err(DrainError::NotRequired);
        }
        match drain.step(now, &mut self.io) {
            Ok(false) => Ok(false),
            Ok(true) => unsafe { self.uart_resume_after_drain() }
                .map(|()| true)
                .map_err(DrainError::Resume),
            Err(error) => {
                self.stopped = true;
                Err(DrainError::Drain(error))
            }
        }
    }









    pub unsafe fn automatic_uart_turn(
        &mut self,
        schedule: &mut crate::composite_schedule::Schedule,
        drain: &mut Option<crate::composite_drain::Drain>,
        now: u64,
        idle_ticks: u64,
        read_clock: impl FnOnce() -> u64,
    ) -> Result<bool, AutomaticError<<I as Io>::Error>>
    where
        I: crate::composite_drain::DrainIo<Error = <I as Io>::Error>,
    {
        if idle_ticks == 0 {
            self.stopped = true;
            return Err(AutomaticError::InvalidIdle);
        }
        if let Some(active) = drain.as_mut() {
            match unsafe { self.uart_drain_step(active, now) } {
                Ok(false) => return Ok(false),
                Ok(true) => {
                    *drain = None;
                    return Ok(true);
                }
                Err(DrainError::Resume(ResumeError::Link(crate::composite_uart::Error::Busy))) => {
                    let finished = read_clock();
                    if finished < now {
                        self.stopped = true;
                        return Err(AutomaticError::Drain(DrainError::Drain(
                            crate::composite_drain::Error::ClockRegression,
                        )));
                    }
                    *drain = Some(
                        crate::composite_drain::Drain::new(finished, idle_ticks)
                            .map_err(|_| AutomaticError::InvalidIdle)?,
                    );
                    return Ok(false);
                }
                Err(error) => return Err(AutomaticError::Drain(error)),
            }
        }
        let completed = core::cell::Cell::new(now);
        let timed_clock = || {
            let value = read_clock();
            completed.set(value);
            value
        };
        match unsafe { self.scheduled_uart_turn(schedule, now, timed_clock) } {
            Ok(progress) => Ok(progress),
            Err(ScheduledError::Runtime(RuntimeError::Uart(_))) => {
                *drain = Some(
                    crate::composite_drain::Drain::new(completed.get(), idle_ticks)
                        .map_err(|_| AutomaticError::InvalidIdle)?,
                );
                Ok(false)
            }
            Err(error) => Err(AutomaticError::Turn(error)),
        }
    }
}
