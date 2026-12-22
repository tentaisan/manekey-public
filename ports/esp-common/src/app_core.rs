#[cfg(feature = "ap-ecc-composite")]
use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU32, Ordering};

use esp_hal::system::{AppCoreGuard, Cpu, CpuControl, Error, Stack};
use manekey::{
    boundary::mailbox::{LocalMailboxWorker, MailboxEndpoint, MailboxOperationService},
    ctaphid::trusted::{TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX, TrustedBackend},
};





































































pub struct AppCoreTrustedWorker<const STACK_SIZE: usize> {
    stack: &'static mut Stack<STACK_SIZE>,
    endpoint: &'static MailboxEndpoint<TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX>,
    marker: &'static AtomicU32,
}

impl<const STACK_SIZE: usize> AppCoreTrustedWorker<STACK_SIZE> {

    #[cfg(feature = "ap-ecc-composite")]
    pub fn start_prepared_with_apdu<S, A, C, const REQUEST: usize, const RESPONSE: usize>(
        self,
        cpu_control: &mut CpuControl<'static>,
        fido: &'static mut LocalMailboxWorker<S, TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX>,
        apdu: &'static mut manekey::boundary::apdu_mailbox::Worker<A, C, REQUEST, RESPONSE>,
        shared: &'static manekey::boundary::apdu_mailbox::Shared<REQUEST, RESPONSE>,
        reservation: &'static AtomicBool,
        fault: &'static AtomicBool,
        clock: fn() -> u32,
        marker_threshold: u32,
    ) -> Result<(AppCoreGuard<'static>, u32), Error>
    where
        S: MailboxOperationService + Send + 'static,
        A: manekey::frontend::apdu::ApduHandler<C> + Send + 'static,
        C: manekey::boundary::apdu_mailbox::ApduContext + Send + 'static,
        manekey::boundary::apdu_mailbox::Worker<A, C, REQUEST, RESPONSE>: Send,
    {
        use manekey::boundary::{apdu_mailbox::pump_mailbox_when_fido_idle, mailbox::MailboxState};









        #[cfg(feature = "wroom-cooperative-flash")]
        crate::flash_rendezvous::begin_app_core_start();
        let guard = cpu_control.start_app_core(self.stack, move || {
            #[cfg(feature = "wroom-cooperative-flash")]
            crate::flash_rendezvous::install_core1();




            let mut marker_value = Cpu::current() as u32;
            loop {
                marker_value = marker_value.wrapping_add(1);
                self.marker.store(marker_value, Ordering::Release);
                if fault.load(Ordering::Acquire) {
                    reservation.store(true, Ordering::Release);
                    core::hint::spin_loop();
                    continue;
                }
                let fido_result = fido.pump_once(self.endpoint);
                if fido_result.is_err() {
                    reservation.store(true, Ordering::Release);
                    fault.store(true, Ordering::Release);
                    continue;
                }


                if reservation.load(Ordering::Acquire) {
                    let idle = match self.endpoint.state() {
                        Ok(state) => state == MailboxState::Idle,
                        Err(_) => {
                            reservation.store(true, Ordering::Release);
                            fault.store(true, Ordering::Release);
                            continue;
                        }
                    };


                    let apdu_result =
                        pump_mailbox_when_fido_idle(!idle, apdu, shared, clock, fault);


                    if apdu_result.is_err() {
                        reservation.store(true, Ordering::Release);
                        fault.store(true, Ordering::Release);
                    }




                }




                core::hint::spin_loop();
            }
        })?;
        let marker = wait_for_trusted_worker_marker(self.marker, marker_threshold);
        Ok((guard, marker))
    }


    #[cfg(feature = "ap-ecc-composite")]
    pub fn start_with_apdu<T, A, C, const REQUEST: usize, const RESPONSE: usize>(
        self,
        cpu_control: &mut CpuControl<'static>,
        dispatcher: T,
        apdu_worker: &'static mut manekey::boundary::apdu_mailbox::Worker<A, C, REQUEST, RESPONSE>,
        apdu_shared: &'static manekey::boundary::apdu_mailbox::Shared<REQUEST, RESPONSE>,
        reservation: &'static AtomicBool,
        fault: &'static AtomicBool,
        clock: fn() -> u32,
        marker_threshold: u32,
    ) -> Result<(AppCoreGuard<'static>, u32), Error>
    where
        T: TrustedBackend + Send + 'static,
        A: manekey::frontend::apdu::ApduHandler<C> + Send + 'static,
        C: manekey::boundary::apdu_mailbox::ApduContext + Send + 'static,
        manekey::boundary::apdu_mailbox::Worker<A, C, REQUEST, RESPONSE>: Send,
    {
        use manekey::boundary::{apdu_mailbox::pump_mailbox_when_fido_idle, mailbox::MailboxState};










        let guard = cpu_control.start_app_core(self.stack, move || {






















            let mut fido = LocalMailboxWorker::new(dispatcher);
            let mut marker_value = Cpu::current() as u32;
            loop {
                marker_value = marker_value.wrapping_add(1);
                self.marker.store(marker_value, Ordering::Release);
                if fault.load(Ordering::Acquire) {
                    reservation.store(true, Ordering::Release);
                    core::hint::spin_loop();
                    continue;
                }
                if fido.pump_once(self.endpoint).is_err() {
                    reservation.store(true, Ordering::Release);
                    fault.store(true, Ordering::Release);
                    continue;
                }
                if reservation.load(Ordering::Acquire) {
                    let idle = match self.endpoint.state() {
                        Ok(state) => state == MailboxState::Idle,
                        Err(_) => {
                            reservation.store(true, Ordering::Release);
                            fault.store(true, Ordering::Release);
                            continue;
                        }
                    };
                    let result =
                        pump_mailbox_when_fido_idle(!idle, apdu_worker, apdu_shared, clock, fault);



















                    if result.is_err() {
                        reservation.store(true, Ordering::Release);
                        fault.store(true, Ordering::Release);
                    }
                }
                core::hint::spin_loop();
            }
        })?;
        let marker = wait_for_trusted_worker_marker(self.marker, marker_threshold);
        Ok((guard, marker))
    }


    pub fn start_prepared<S: MailboxOperationService + Send + 'static>(
        self,
        cpu_control: &mut CpuControl<'static>,
        worker: &'static mut LocalMailboxWorker<S, TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX>,
        marker_threshold: u32,
    ) -> Result<(AppCoreGuard<'static>, u32), Error> {
        let guard = cpu_control.start_app_core(self.stack, move || {
            let mut marker_value = Cpu::current() as u32;
            loop {
                marker_value = marker_value.wrapping_add(1);
                self.marker.store(marker_value, Ordering::Release);
                let _ = worker.pump_once(self.endpoint);
                core::hint::spin_loop();
            }
        })?;
        let marker = wait_for_trusted_worker_marker(self.marker, marker_threshold);
        Ok((guard, marker))
    }

    pub const fn new(
        stack: &'static mut Stack<STACK_SIZE>,
        endpoint: &'static MailboxEndpoint<TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX>,
        marker: &'static AtomicU32,
    ) -> Self {
        Self {
            stack,
            endpoint,
            marker,
        }
    }

    pub fn start<T: TrustedBackend + Send + 'static>(
        self,
        cpu_control: &mut CpuControl<'static>,
        dispatcher: T,
        marker_threshold: u32,
    ) -> Result<(AppCoreGuard<'static>, u32), Error> {
        let guard = cpu_control.start_app_core(self.stack, move || {
            run_trusted_worker(dispatcher, self.endpoint, self.marker)
        })?;
        let marker = wait_for_trusted_worker_marker(self.marker, marker_threshold);
        Ok((guard, marker))
    }
}












pub fn wait_for_trusted_worker_marker(marker: &AtomicU32, threshold: u32) -> u32 {
    loop {
        let value = marker.load(Ordering::Acquire);
        if value >= threshold {
            return value;
        }
        core::hint::spin_loop();
    }
}

pub fn run_trusted_worker<T: TrustedBackend>(
    dispatcher: T,
    endpoint: &'static MailboxEndpoint<TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX>,
    marker: &'static AtomicU32,
) -> ! {
    let mut worker = LocalMailboxWorker::new(dispatcher);
    let mut marker_value = Cpu::current() as u32;

    loop {
        marker_value = marker_value.wrapping_add(1);
        marker.store(marker_value, Ordering::Release);
        let _ = worker.pump_once(endpoint);
        core::hint::spin_loop();
    }
}
