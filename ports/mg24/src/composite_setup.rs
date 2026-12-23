
use manekey::{
    application::ObjectError,
    authorization::{AuthorizationGrant, AuthorizationSession},
    crypto_service::{entropy::EntropySource, rsa::RsaPrivateOperations},
};


pub struct SetupPrompt<P, O> {
    presence: P,
    output: O,
}

impl<P, O> SetupPrompt<P, O> {
    pub const fn new(presence: P, output: O) -> Self { Self { presence, output } }
}

impl<P: manekey::presence::UserPresence, O: manekey::user_interface::UiStatusOutput>
    manekey::presence::UserPresence for SetupPrompt<P, O>
{
    fn is_present(&mut self) -> bool { self.presence.is_present() }
    fn begin_wait(&mut self) {
        self.presence.begin_wait();
        self.output.set_ui_hint(manekey::presence::PresenceUiHint::TouchRequired);
    }
    fn poll(&mut self) -> manekey::presence::PresenceStatus {
        let status = self.presence.poll();
        if status != manekey::presence::PresenceStatus::Pending {
            self.output.set_ui_hint(manekey::presence::PresenceUiHint::Idle);
        }
        status
    }
    fn cancel(&mut self) {
        self.presence.cancel();
        self.output.set_ui_hint(manekey::presence::PresenceUiHint::Idle);
    }
}









#[allow(clippy::too_many_arguments)]
pub unsafe fn poll<P, F, E, C, R, M>(
    worker: &mut manekey_platform_support::composite_setup_worker::SetupWorker<P>,
    queue: &Shared<M>,
    candidate: F,
    entropy: E,
    clock: C,
    piv_rsa: R,
    pgp_rsa: R,
    now_ms: u64,
) where
    P: manekey::presence::UserPresence,
    F: Flash + Clone,
    E: EntropySource + Clone,
    R: RsaPrivateOperations,
    M: embassy_sync::blocking_mutex::raw::RawMutex,
{
    let preflight_candidate = candidate.clone();
    worker.poll_with_card_authorization(
        queue,
        now_ms,
        || preflight(preflight_candidate).is_ok(),
        |request, piv, piv_grant, pgp, pgp_grant| {
            unsafe {
                initialize_pair(
                    queue, request, candidate, entropy, clock, piv_rsa, pgp_rsa,
                    piv, piv_grant, pgp, pgp_grant, now_ms,
                )
            }
            .is_ok()
        },
    );
}
use manekey_platform_support::{
    composite_maintenance::{NativeRequest, Shared},
    object_media::{Flash, applications, binding::Binding, page_stride::PageSlots,
        paired_maintenance::{self, OpenPgpProfile}},
};



pub struct Serial {
    input: manekey_platform_support::composite_setup_serial::SetupSerial,
    output: [u8; 64],
    length: usize,
    offset: usize,
    stopped: bool,
    received: bool,
}
impl Serial {
    pub fn new() -> Self {
        Self { input: manekey_platform_support::composite_setup_serial::SetupSerial::new(),
            output: [0; 64], length: 0, offset: 0, stopped: false, received: false }
    }


    pub fn step<M: embassy_sync::blocking_mutex::raw::RawMutex, I: crate::composite_uart_pump::Io>(
        &mut self, queue: &Shared<M>, io: &mut I,
    ) -> Result<(), I::Error> {
        if self.stopped { return Ok(()); }
        self.received = false;
        let result = (|| {
            io.check_fault()?;
            if self.length != 0 {
                while self.offset < self.length {
                    if !io.write(self.output[self.offset])? { return Ok(()); }
                    self.offset += 1;
                }
                if !io.tx_idle()? { return Ok(()); }
                self.output.fill(0);
                self.length = 0;
                self.offset = 0;
                return Ok(());
            }
            for _ in 0..64 {
                let Some(byte) = io.read()? else { break };
                self.received = true;
                if let Some(response) = self.input.push_with_short_status(queue, byte) {
                    self.output = response;
                    self.length = self.output.len();
                    break;
                }
            }
            Ok(())
        })();
        if result.is_err() {
            self.abort(queue);
        }
        result
    }
    pub fn timeout<M: embassy_sync::blocking_mutex::raw::RawMutex>(&mut self, queue: &Shared<M>) {
        self.input.timeout(queue);
    }
    fn abort<M: embassy_sync::blocking_mutex::raw::RawMutex>(&mut self, queue: &Shared<M>) {
        self.input.disconnect(queue);
        self.output.fill(0);
        self.length = 0;
        self.offset = 0;
        self.stopped = true;
    }
}



pub struct Runner<P> {
    serial: Serial,
    worker: manekey_platform_support::composite_setup_worker::SetupWorker<P>,
    last_clock: Option<u64>,
    last_receive: Option<u64>,
}
impl<P: manekey::presence::UserPresence> Runner<P> {
    pub fn new(presence: P, public_fixture_only: bool) -> Self {
        Self { serial: Serial::new(), worker: manekey_platform_support::composite_setup_worker::SetupWorker::new(presence, public_fixture_only), last_clock: None, last_receive: None }
    }
    pub fn waiting_for_presence(&self) -> bool { self.worker.is_waiting_for_presence() }
    pub fn stopped(&self) -> bool { self.serial.stopped }





    #[allow(clippy::too_many_arguments)]
    pub unsafe fn turn<M, F, E, C, R, I>(
        &mut self, queue: &Shared<M>, io: &mut I, candidate: F, entropy: E,
        clock: C, piv_rsa: R, pgp_rsa: R, now_ms: u64,
    ) -> Result<(), I::Error>
    where
        M: embassy_sync::blocking_mutex::raw::RawMutex,
        F: Flash + Clone,
        E: EntropySource + Clone,
        R: RsaPrivateOperations,
        I: crate::composite_uart_pump::Io,
    {
        if self.serial.stopped { return Ok(()); }
        if self.last_clock.is_some_and(|previous| now_ms < previous)
            || (self.serial.input.is_incomplete() && self.last_receive.is_some_and(|last| now_ms.saturating_sub(last) >= 5_000))
        {
            self.serial.abort(queue);
            self.worker.poll(queue, || false, |_| false);
            return Ok(());
        }
        self.last_clock = Some(now_ms);
        if let Err(error) = self.serial.step(queue, io) {
            self.worker.poll(queue, || false, |_| false);
            return Err(error);
        }
        if self.serial.received { self.last_receive = Some(now_ms); }
        if !self.serial.input.is_incomplete() { self.last_receive = None; }
        unsafe { poll(&mut self.worker, queue, candidate, entropy, clock, piv_rsa, pgp_rsa, now_ms) };
        Ok(())
    }
    pub fn timeout<M: embassy_sync::blocking_mutex::raw::RawMutex>(&mut self, queue: &Shared<M>) {
        if self.serial.input.is_incomplete() {
            self.serial.abort(queue);
            self.worker.poll(queue, || false, |_| false);
        } else {
            self.serial.timeout(queue);
        }
    }
    pub fn stop<M: embassy_sync::blocking_mutex::raw::RawMutex>(&mut self, queue: &Shared<M>) {
        self.serial.abort(queue);
        self.worker.poll(queue, || false, |_| false);
    }
}



pub struct Engine<P, M: embassy_sync::blocking_mutex::raw::RawMutex, F, E, I> {
    runner: Runner<P>,
    queue: Shared<M>,
    io: I,
    candidate: F,
    entropy: E,
}

#[derive(Debug, PartialEq, Eq)]
pub enum EngineError<E> { Clock, Transport(E), Stopped }



pub use crate::clock_watch::ClockWatch;

impl<P: manekey::presence::UserPresence, M: embassy_sync::blocking_mutex::raw::RawMutex,
    F: Flash + Clone, E: EntropySource + Clone, I: crate::composite_uart_pump::Io>
    Engine<P, M, F, E, I>
{
    pub fn new(presence: P, public_fixture_only: bool, io: I, candidate: F, entropy: E) -> Self {
        Self { runner: Runner::new(presence, public_fixture_only), queue: Shared::<M>::new(),
            io, candidate, entropy }
    }
    pub fn waiting_for_presence(&self) -> bool { self.runner.waiting_for_presence() }
    pub fn stop(&mut self) { self.runner.stop(&self.queue); }









    pub unsafe fn turn<C, R>(&mut self, valid_clock: bool, now_ms: u64,
        clock: C, piv_rsa: R, pgp_rsa: R) -> Result<(), EngineError<I::Error>>
    where R: RsaPrivateOperations {
        if self.runner.stopped() { return Err(EngineError::Stopped); }
        if !valid_clock {
            self.runner.stop(&self.queue);
            return Err(EngineError::Clock);
        }
        unsafe { self.runner.turn(&self.queue, &mut self.io, self.candidate.clone(),
            self.entropy.clone(), clock, piv_rsa, pgp_rsa, now_ms) }
            .map_err(EngineError::Transport)?;
        if self.runner.stopped() { return Err(EngineError::Stopped); }
        Ok(())
    }






    pub unsafe fn turn_observed<C, R>(&mut self, watch: &mut ClockWatch, ticks: u64,
        cycles: u32, frequency: u32, clock: C, piv_rsa: R, pgp_rsa: R)
        -> Result<(), EngineError<I::Error>>
    where R: RsaPrivateOperations {
        let now = watch.observe(ticks, cycles, frequency);
        unsafe { self.turn(now.is_some(), now.unwrap_or(0), clock, piv_rsa, pgp_rsa) }
    }







    #[cfg(feature = "composite-tz-owner-offline")]
    pub unsafe fn turn_checked_secure<C, R>(
        &mut self, clock: &core::cell::RefCell<C>, piv_rsa: R, pgp_rsa: R,
    ) -> Result<(), EngineError<I::Error>>
    where
        C: crate::composite_tz_presence::ProtectedCheckedMillis,
        R: RsaPrivateOperations,
    {
        let now = crate::composite_tz_presence::sample_shared(clock);
        let authorization = crate::composite_tz_presence::SharedCheckedClock::new(clock);
        unsafe { self.turn(now.is_some(), now.unwrap_or(0), authorization, piv_rsa, pgp_rsa) }
    }
}


pub fn preflight<F: Flash + Clone>(candidate: F) -> Result<(), ObjectError> {
    let flash = PageSlots::<_, 8192, 4096>::new(candidate)?;
    let (piv, pgp) = crate::composite_layout::logical_layouts();
    applications::preflight_blank_pair(&flash, Binding::<4096, 3072>::new(piv), Binding::<8192, 6144>::new(pgp))
}










#[allow(clippy::too_many_arguments)]
pub unsafe fn initialize_pair<F, E, C, R, M>(
    queue: &Shared<M>,
    request: &NativeRequest,
    candidate: F,
    entropy: E,
    clock: C,
    piv_rsa: R,
    pgp_rsa: R,
    piv_session: &AuthorizationSession,
    piv_grant: AuthorizationGrant,
    pgp_session: &AuthorizationSession,
    pgp_grant: AuthorizationGrant,
    now_ms: u64,
) -> Result<(), ObjectError>
where
    F: Flash + Clone,
    E: EntropySource + Clone,
    R: RsaPrivateOperations,
    M: embassy_sync::blocking_mutex::raw::RawMutex,
{
    let flash = PageSlots::<_, 8192, 4096>::new(candidate)?;
    let (piv, pgp) = crate::composite_layout::logical_layouts();
    #[cfg(any(feature = "composite-ecc-setup-offline", any()                                           ))]
    let pgp_profile = OpenPgpProfile::EccOnly;
    #[cfg(not(any(feature = "composite-ecc-setup-offline", any()                                           )))]
    let pgp_profile = OpenPgpProfile::RsaAndEcc;
    paired_maintenance::initialize_pair(
        queue, request, flash, Binding::<4096, 3072>::new(piv), Binding::<8192, 6144>::new(pgp),
        entropy, clock, piv_rsa, pgp_rsa, pgp_profile,
        piv_session, piv_grant, pgp_session, pgp_grant, now_ms, || Ok(()),
    )
}
