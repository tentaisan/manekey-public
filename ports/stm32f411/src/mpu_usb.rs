


use embassy_stm32::{bind_interrupts, peripherals, usb};
const _: () = assert!(
    manekey::transport::usb::embassy::privileged_pump::HID_ENABLED,
    "F411 FIDO MPU requires HID; CCID-only features cannot be unified into it"
);
bind_interrupts!(pub struct Irqs { OTG_FS => usb::InterruptHandler<peripherals::USB_OTG_FS>; });
#[cfg(feature = "usb-ccid")]
pub use manekey::transport::usb::embassy::privileged_pump::{
    BulkPacket, receive_ccid, send_ccid, take_abort,
};
pub use manekey::transport::usb::embassy::privileged_pump::{generation, receive, send};
pub fn pump() {
    manekey::transport::usb::embassy::privileged_pump::pump();
    #[cfg(any(feature = "f411-setup-worker-core", any()                                  ))]
    setup_pump::poll_pending_finish();





}




#[cfg(any(feature = "f411-migration-cutover-on-boot", feature = "f411-setup-transport-core", any()                               ))]
pub mod setup_capture {
    use core::cell::RefCell;
    use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
    use embassy_usb::driver::{
        Driver as UsbDriver, EndpointAddress, EndpointAllocError, EndpointType,
    };
    use embassy_usb_synopsys_otg::AllocatedOutQuarantine;

    type Handle = AllocatedOutQuarantine<'static, CriticalSectionRawMutex>;
    struct State {
        armed: bool,
        handle: Option<Handle>,
        ccid: Option<Handle>,
        response_generation: Option<u32>,
        guard_responses: bool,
    }
    pub struct Capture(Mutex<CriticalSectionRawMutex, RefCell<State>>);
    impl Capture {
        pub const fn new() -> Self {
            Self(Mutex::new(RefCell::new(State {
                armed: false,
                handle: None,
                ccid: None,
                response_generation: None,
                guard_responses: false,
            })))
        }
        pub fn arm(&self) -> bool {
            self.arm_inner(false)
        }
        pub fn arm_guarded(&self) -> bool {
            self.arm_inner(true)
        }
        fn arm_inner(&self, guard_responses: bool) -> bool {
            self.0.lock(|s| {
                let mut s = s.borrow_mut();
                if s.armed || s.handle.is_some() {
                    false
                } else {
                    s.armed = true;
                    s.guard_responses = guard_responses;
                    true
                }
            })
        }
        pub fn ready(&self) -> bool {
            self.0.lock(|s| {
                let s = s.borrow();
                !s.armed && s.handle.is_some()
            })
        }
        pub fn generation(&self) -> Option<u32> {
            self.0
                .lock(|s| s.borrow().handle.as_ref().map(Handle::generation))
        }
        pub fn quarantine(&self, generation: u32) -> bool {
            self.0.lock(|s| {
                let s = s.borrow();
                if let Some(handle) = &s.handle {
                    handle.quarantine_if_generation(generation)
                } else {
                    false
                }
            })
        }
        pub fn process_if_current(&self, generation: u32, action: &mut dyn FnMut()) -> bool {
            self.0.lock(|s| {
                let s = s.borrow();
                s.handle.as_ref().is_some_and(|handle| handle.process_if_generation(generation, action))
            })
        }
        pub fn bind_response(&self, generation: u32) -> bool {
            self.0.lock(|s| {
                let mut s = s.borrow_mut();
                let valid = s.handle.as_ref().is_some_and(|handle| {
                    handle.process_if_generation(generation, &mut || {})
                });
                s.response_generation = if valid { Some(generation) } else { None };
                valid
            })
        }
        fn response_generation(&self) -> Option<u32> {
            self.0.lock(|s| s.borrow().response_generation)
        }
        pub fn finish(&self, generation: u32, ticket: manekey::authorization::request_queue::Ticket, shared: &manekey_platform_support::composite_maintenance::Shared) -> bool {
            self.0.lock(|s| {
                let s = s.borrow();
                let (_, _, current_ticket) = shared.composite_setup_observation();
                current_ticket == Some(ticket)
                    && s.handle.as_ref().is_some_and(|handle| handle.disconnect_if_generation(generation))
            })
        }
        #[cfg(any(feature = "f411-setup-transport-core", any()                                  ))]
        pub fn disconnect_terminal(&self) {
            self.0.lock(|s| {
                if let Some(handle) = &s.borrow().handle {
                    handle.disconnect_terminal();
                }
            });
        }

        pub fn quarantine_both(&self) -> bool {
            self.0.lock(|s| {
                let s = s.borrow();
                let (Some(hid), Some(ccid)) = (&s.handle, &s.ccid) else { return false };
                let hid_generation = hid.generation();
                let ccid_generation = ccid.generation();
                hid.quarantine_if_generation(hid_generation)
                    && ccid.quarantine_if_generation(ccid_generation)
            })
        }
        pub fn quarantined_slots_clear(&self) -> bool {
            self.0.lock(|s| {
                let s = s.borrow();
                let (Some(hid), Some(ccid)) = (&s.handle, &s.ccid) else { return false };
                hid.quarantined_slot_is_clear(hid.generation())
                    && ccid.quarantined_slot_is_clear(ccid.generation())
            })
        }
    }
    pub struct Driver {
        inner: embassy_stm32::usb::Driver<'static, embassy_stm32::peripherals::USB_OTG_FS>,
        capture: &'static Capture,
    }
    #[cfg(feature = "f411-setup-transport-core")]
    pub struct SetupIn {
        inner: <embassy_stm32::usb::Driver<'static, embassy_stm32::peripherals::USB_OTG_FS> as UsbDriver<'static>>::EndpointIn,
        capture: &'static Capture,
        guarded: bool,
    }
    #[cfg(all(feature = "f411-setup-transport-core", feature = "f411-otg-ccid-tracking"))]
    impl SetupIn {
        pub(super) fn tracked_endpoint(&self) -> &<embassy_stm32::usb::Driver<'static, embassy_stm32::peripherals::USB_OTG_FS> as UsbDriver<'static>>::EndpointIn {
            &self.inner
        }
    }
    #[cfg(feature = "f411-setup-transport-core")]
    impl embassy_usb::driver::Endpoint for SetupIn {
        fn info(&self) -> &embassy_usb::driver::EndpointInfo { self.inner.info() }
        async fn wait_enabled(&mut self) { self.inner.wait_enabled().await }
    }
    #[cfg(feature = "f411-setup-transport-core")]
    impl embassy_usb::driver::EndpointIn for SetupIn {
        async fn write(&mut self, buf: &[u8]) -> Result<(), embassy_usb::driver::EndpointError> {
            use core::future::poll_fn;
            if !self.guarded { return self.inner.write(buf).await; }
            let Some(generation) = self.capture.response_generation() else {
                return Err(embassy_usb::driver::EndpointError::Disabled);
            };
            let capture = self.capture;
            let mut future = core::pin::pin!(self.inner.write(buf));
            poll_fn(|cx| {
                manekey_platform_support::composite_setup_usb::poll_bound_write(
                    generation,
                    &mut |generation, action| capture.process_if_current(generation, action),
                    future.as_mut(),
                    cx,
                )
            }).await
        }
    }
    impl Driver {
        pub fn new(
            inner: embassy_stm32::usb::Driver<'static, embassy_stm32::peripherals::USB_OTG_FS>,
            capture: &'static Capture,
        ) -> Self {
            Self { inner, capture }
        }
    }
    impl UsbDriver<'static> for Driver {
        type EndpointOut = <embassy_stm32::usb::Driver<
            'static,
            embassy_stm32::peripherals::USB_OTG_FS,
        > as UsbDriver<'static>>::EndpointOut;
        #[cfg(feature = "f411-setup-transport-core")]
        type EndpointIn = SetupIn;
        #[cfg(not(feature = "f411-setup-transport-core"))]
        type EndpointIn = <embassy_stm32::usb::Driver<'static, embassy_stm32::peripherals::USB_OTG_FS> as UsbDriver<'static>>::EndpointIn;
        type ControlPipe = <embassy_stm32::usb::Driver<
            'static,
            embassy_stm32::peripherals::USB_OTG_FS,
        > as UsbDriver<'static>>::ControlPipe;
        type Bus = <embassy_stm32::usb::Driver<'static, embassy_stm32::peripherals::USB_OTG_FS> as UsbDriver<'static>>::Bus;
        fn alloc_endpoint_in(
            &mut self,
            ty: EndpointType,
            addr: Option<EndpointAddress>,
            size: u16,
            interval: u8,
        ) -> Result<Self::EndpointIn, EndpointAllocError> {
            #[cfg(feature = "f411-setup-transport-core")]
            {
            let guarded = self.capture.0.lock(|s| {
                let s = s.borrow();
                s.armed && s.guard_responses
            });
            if guarded && (ty != EndpointType::Interrupt || size != 64) {
                return Err(EndpointAllocError);
            }
            let inner = self.inner.alloc_endpoint_in(ty, addr, size, interval)?;
            Ok(SetupIn { inner, capture: self.capture, guarded })
            }
            #[cfg(not(feature = "f411-setup-transport-core"))]
            self.inner.alloc_endpoint_in(ty, addr, size, interval)
        }
        fn alloc_endpoint_out(
            &mut self,
            ty: EndpointType,
            addr: Option<EndpointAddress>,
            size: u16,
            interval: u8,
        ) -> Result<Self::EndpointOut, EndpointAllocError> {
            let armed = self.capture.0.lock(|s| s.borrow().armed);
            if armed && (ty != EndpointType::Interrupt || size != 64) {
                return Err(EndpointAllocError);
            }
            let endpoint = self.inner.alloc_endpoint_out(ty, addr, size, interval)?;
            self.capture.0.lock(|s| {
                let mut s = s.borrow_mut();
                if s.armed {
                    s.handle = Some(endpoint.out_quarantine_handle());
                    s.armed = false;
                } else if s.handle.is_some() && s.ccid.is_none() && ty == EndpointType::Bulk && size == 64 {
                    s.ccid = Some(endpoint.out_quarantine_handle());
                }
            });
            Ok(endpoint)
        }
        fn start(self, size: u16) -> (Self::Bus, Self::ControlPipe) {
            self.inner.start(size)
        }
    }

    pub async fn run_setup(
        hid: embassy_usb::class::hid::HidReaderWriter<'static, Driver, 64, 64>,
        shared: &'static manekey_platform_support::composite_maintenance::Shared,
        disconnected: &'static core::sync::atomic::AtomicBool,
        capture: &'static Capture,
    ) {
        assert!(capture.ready());
        manekey_platform_support::composite_setup_usb::run_with_generation(
            hid,
            shared,
            disconnected,
            || capture.generation().unwrap_or(u32::MAX),
            |generation| capture.quarantine(generation),
            |generation, action| capture.process_if_current(generation, action),
            |generation| capture.bind_response(generation),
            |generation, ticket| capture.finish(generation, ticket, shared),
        )
        .await;
    }
}



#[cfg(any(feature = "f411-setup-worker-core", any()                               ))]
pub mod setup_pump {
    use super::setup_capture::{Capture, Driver};
    use core::cell::RefCell;
    use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
    use manekey::transport::usb::embassy::privileged_pump::{self, SetupHooks};
    use manekey_platform_support::{
        composite_maintenance::Shared,
        composite_setup_frame::{FinishDecision, FinishGuard, Outcome, SetupFrame},
    };
    use manekey::authorization::request_queue::{Status, Ticket};

    pub static QUEUE: Shared = Shared::new();
    static CAPTURE: Capture = Capture::new();
    struct Frame {
        parser: SetupFrame,
        last_input: Option<u64>,
        finish: FinishGuard<Ticket>,
        acknowledged: Option<(u32, u32, Ticket)>,
        pending_finish: Option<u32>,
    }
    static FRAME: Mutex<CriticalSectionRawMutex, RefCell<Option<Frame>>> =
        Mutex::new(RefCell::new(None));






























































    fn report(generation: u32, bytes: &mut [u8; 64]) {
        let outcome = FRAME.lock(|frame| {
            frame.borrow_mut().as_mut().map(|frame| {
                let outcome = frame.parser.push_report(&QUEUE, bytes);
                frame.last_input = if outcome == Outcome::Pending {
                    Some(embassy_time::Instant::now().as_millis())
                } else { None };
                outcome
            })
        });
        if outcome == Some(Outcome::Finish) && queue_finish(generation) {
            return;
        }
        let mut reply = [0; 64];
        reply[0] = match &outcome {
            Some(Outcome::Pending) => 1,
            Some(Outcome::Accepted) => 2,
            Some(Outcome::Rejected | Outcome::Finish) | None => 3,
            Some(Outcome::Cancelled) => {
                if let Some(epoch) = CAPTURE.generation() { let _ = CAPTURE.quarantine(epoch); }
                4
            }
            Some(Outcome::Status { status, busy, .. }) => {
                reply[1] = *status;
                reply[2] = u8::from(*busy);
                5
            }
        };
        if !privileged_pump::send_setup(generation, reply) {
            reset();
            if let Some(epoch) = CAPTURE.generation() { let _ = CAPTURE.quarantine(epoch); }
        } else {
            FRAME.lock(|frame| {
                if let Some(frame) = frame.borrow_mut().as_mut() {
                    let ticket = match outcome {
                        Some(Outcome::Status { status, busy: false, ticket })
                            if status == Status::Success as u8 => ticket,
                        _ => None,
                    };
                    if let Some(epoch) = CAPTURE.generation() {
                        frame.finish.report(generation, epoch, ticket);
                    } else {
                        frame.finish.clear();
                    }
                    frame.acknowledged = None;
                    frame.pending_finish = None;
                }
            });
        }
    }

    fn reset() {
        FRAME.lock(|frame| {
            if let Some(frame) = frame.borrow_mut().as_mut() {
                frame.parser.disconnect(&QUEUE);
                frame.last_input = None;
                frame.finish.clear();
                frame.acknowledged = None;
                frame.pending_finish = None;
            } else {
                QUEUE.cancel();
            }
        });
    }




    fn queue_finish(generation: u32) -> bool {
        FRAME.lock(|frame| {
            let mut frame = frame.borrow_mut();
            let Some(frame) = frame.as_mut() else { return false };
            let Some(epoch) = CAPTURE.generation() else { mark_finish(10); return false };
            let (_, _, ticket) = QUEUE.composite_setup_observation();
            if frame.finish.decide(generation, epoch, ticket, reset_handoff_qualified(), true) != FinishDecision::Proceed {
                mark_finish(11);
                frame.finish.clear();
                frame.pending_finish = None;
                return false;
            }
            frame.pending_finish = Some(generation);
            mark_finish(15);
            true
        })
    }

    fn accept_finish(generation: u32) -> bool {
        FRAME.lock(|frame| {
            let mut frame = frame.borrow_mut();
            let Some(frame) = frame.as_mut() else { return false };
            let Some(epoch) = CAPTURE.generation() else { mark_finish(10); return false };
            let (_, _, ticket) = QUEUE.composite_setup_observation();
            match frame.finish.decide(generation, epoch, ticket, reset_handoff_qualified(), privileged_pump::setup_outputs_idle()) {
                FinishDecision::Reject => {
                    mark_finish(11);
                    frame.finish.clear();
                    frame.pending_finish = None;
                    return false;
                }
                FinishDecision::Defer => {
                    mark_finish(12);
                    frame.pending_finish = Some(generation);
                    return true;
                }
                FinishDecision::Proceed => {}
            }
            if !CAPTURE.quarantine_both() || !CAPTURE.quarantined_slots_clear() {
                mark_finish(13);
                frame.finish.clear();
                frame.pending_finish = None;
                return false;
            }
            mark_finish(14);
            frame.pending_finish = None;
            frame.acknowledged = ticket.map(|ticket| (generation, epoch, ticket));
            frame.acknowledged.is_some()
        })
    }

    fn mark_finish(reason: u32) {


        let _ = reason;
    }

    #[cfg(any(feature = "f411-setup-worker-core", any()                                  ))]
    pub fn poll_pending_finish() {
        let pending = FRAME.lock(|frame| frame.borrow().as_ref().and_then(|frame| frame.pending_finish));
        if let Some(generation) = pending { let _ = accept_finish(generation); }
    }


    #[cfg(any(feature = "f411-setup-worker-core", any()                                  ))]
    fn finish(generation: u32) -> bool {
        FRAME.lock(|frame| {
            let frame = frame.borrow();
            let Some(frame) = frame.as_ref() else { return false };
            let Some((ack_generation, epoch, ticket)) = frame.acknowledged else { return false };
            let (_, _, current) = QUEUE.composite_setup_observation();
            ack_generation == generation && current == Some(ticket)
                && CAPTURE.generation() == Some(epoch)
                && frame.finish.matches(generation, epoch, current)
                && reset_handoff_qualified()
                && CAPTURE.quarantined_slots_clear()
        })
    }
    #[cfg(not(any(feature = "f411-setup-worker-core", any()                                  )))]
    fn finish(_: u32) -> bool { false }

    pub fn scrub() { reset(); }



    pub fn reset_handoff_qualified() -> bool {
        #[cfg(any(any()                                  , any()                               , feature = "f411-standalone-setup"))]
        { true }
        #[cfg(not(any(any()                                  , any()                               , feature = "f411-standalone-setup")))]
        core::hint::black_box(false)
    }


    pub fn prepare_cpu_reset(ticket: Ticket) -> bool {
        let (_, _, current) = QUEUE.composite_setup_observation();
        if current != Some(ticket) || !reset_handoff_qualified() || !CAPTURE.quarantine_both() {
            return false;
        }
        #[cfg(any(feature = "f411-setup-worker-core", any()                                  ))]
        {
            let generation = privileged_pump::generation();
            if !CAPTURE.quarantined_slots_clear() || !privileged_pump::finish_setup(generation) {
                return false;
            }
            cortex_m::peripheral::NVIC::mask(embassy_stm32::interrupt::OTG_FS);
            CAPTURE.disconnect_terminal();
            true
        }
        #[cfg(not(any(feature = "f411-setup-worker-core", any()                                  )))]
        { false }
    }


    pub fn reset_if_finished(ticket: Ticket) {
        critical_section::with(|_| {
            let ready = FRAME.lock(|frame| {
                let frame = frame.borrow();
                let Some(frame) = frame.as_ref() else { return false };
                let Some((generation, epoch, acknowledged)) = frame.acknowledged else { return false };
                let (_, _, current) = QUEUE.composite_setup_observation();
                acknowledged == ticket && current == Some(ticket)
                    && privileged_pump::generation() == generation
                    && CAPTURE.generation() == Some(epoch)
                    && frame.finish.matches(generation, epoch, current)
                    && reset_handoff_qualified()
                    && privileged_pump::setup_outputs_idle()
                    && CAPTURE.quarantined_slots_clear()
            });
            if !ready {
                let acknowledged = FRAME.lock(|frame| frame.borrow().as_ref().is_some_and(|frame| frame.acknowledged.is_some()));
                if acknowledged { mark_finish(16); }
                return;
            }
            if !prepare_cpu_reset(ticket) { mark_finish(17); return; }
            FRAME.lock(|frame| {
                if let Some(frame) = frame.borrow_mut().as_mut() {
                    frame.parser.abandon();
                    frame.finish.clear();
                    frame.acknowledged = None;
                    frame.pending_finish = None;
                }
            });





            cortex_m::peripheral::SCB::sys_reset();
        });
    }

    pub fn expire_partial() {
        let now = embassy_time::Instant::now().as_millis();
        FRAME.lock(|frame| {
            if let Some(frame) = frame.borrow_mut().as_mut() {
                if frame.last_input.is_some_and(|last| now.saturating_sub(last) >= 30_000) {
                    frame.parser.abandon();
                    frame.last_input = None;
                }
            }
        });
    }













































    #[cfg(all(feature = "f411-setup-transport-core", feature = "f411-otg-ccid-tracking"))]
    fn start_captured(driver: Driver) {
        super::start_tracked(driver, |endpoint| super::tracking::setup(endpoint.tracked_endpoint()));
    }
    #[cfg(not(feature = "f411-setup-transport-core"))]
    fn start_captured(driver: Driver) { super::start(driver); }
    #[cfg(all(feature = "f411-setup-transport-core", not(feature = "f411-otg-ccid-tracking")))]
    fn start_captured(driver: Driver) {
        let product = if cfg!(any()                                    ) {
            "ManeKey F411 standalone setup unqualified"
        } else if cfg!(feature = "f411-standalone-setup") {
            "ManeKey F411 standalone"
        } else if cfg!(any()                                 ) {
            "ManeKey F411 blank public fixture always-up"
        } else if cfg!(any()                               ) {
            "ManeKey F411 blank public fixture"
        } else {
            "ManeKey F411 MPU experimental"
        };
        privileged_pump::start(driver, product, "stm32f411-p0");
    }


pub fn start(driver: embassy_stm32::usb::Driver<'static, embassy_stm32::peripherals::USB_OTG_FS>) {
        FRAME.lock(|frame| *frame.borrow_mut() = Some(Frame { parser: SetupFrame::new(), last_input: None, finish: FinishGuard::new(), acknowledged: None, pending_finish: None }));
        if !CAPTURE.arm() || !privileged_pump::begin_setup(SetupHooks { report, reset, finish }) {
            loop { cortex_m::asm::wfi(); }
        }
        start_captured(Driver::new(driver, &CAPTURE));
        if !CAPTURE.ready() {
            loop { cortex_m::asm::wfi(); }
        }
    }

    pub fn start_normal(driver: embassy_stm32::usb::Driver<'static, embassy_stm32::peripherals::USB_OTG_FS>) {
        start_captured(Driver::new(driver, &CAPTURE));
    }


    pub fn normal_driver(driver: embassy_stm32::usb::Driver<'static, embassy_stm32::peripherals::USB_OTG_FS>) -> Driver {
        Driver::new(driver, &CAPTURE)
    }
}
#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
pub struct PrivilegedCcidIo;
#[cfg(feature = "mpu-privileged-ccid-owner-link-probe")]
impl manekey::transport::usb::embassy::privileged_ccid_owner::Pump for PrivilegedCcidIo {
    fn generation(&self) -> u32 {
        generation()
    }
    fn abort(&mut self) -> Option<(u8, u8)> {
        let value = take_abort();
        (value != u32::MAX).then_some((value as u8, (value >> 8) as u8))
    }
    fn receive(&mut self) -> Option<BulkPacket> {
        receive_ccid()
    }
    fn send(&mut self, packet: BulkPacket) -> u32 {
        send_ccid(packet)
    }
}




#[cfg(feature = "f411-otg-ccid-tracking")]
mod tracking {
    use crate::ccid_flash_candidate::{Candidate, Ticket, TransferStatus};
    use crate::ccid_tracking::{accept_reset_epoch, Correlator, Observation};
    use embassy_usb_synopsys_otg::{Endpoint, F411TrackingHandle, F411WriteStatus, In};
    use manekey::transport::usb::embassy::privileged_pump::{self, CcidTrackingHooks};

    static mut HANDLE: Option<F411TrackingHandle<'static>> = None;
    static mut CORRELATOR: Correlator = Correlator::new();
    static mut FLASH_CANDIDATE: Candidate = Candidate::new();
    static mut ACKED_RESET_EPOCH: u32 = 0;





























































    #[inline(always)]
    fn record_loss(reason: u32) {





        let _ = reason;
    }
    pub fn setup(endpoint: &Endpoint<'static, In>) -> CcidTrackingHooks {
        unsafe {
            HANDLE = Some(endpoint.f411_tracking_handle());
        }
        CcidTrackingHooks {
            received,
            queued,
            begin,
            written,
            abort,
            reset,
            bus_reset,
        }
    }
    fn invalidate() {
        unsafe {
            if let Some(handle) = &*core::ptr::addr_of!(HANDLE) {
                handle.cancel();
            }
            (*core::ptr::addr_of_mut!(CORRELATOR)).invalidate();
            (*core::ptr::addr_of_mut!(FLASH_CANDIDATE)).revoke();
        }
    }
    fn received(generation: u32, packet: &[u8]) {
        unsafe {




            (*core::ptr::addr_of_mut!(FLASH_CANDIDATE)).receive(generation, packet);








        }
    }
    fn queued() {
        unsafe {
            (*core::ptr::addr_of_mut!(FLASH_CANDIDATE)).queued();
        }
    }
    fn begin(generation: u32, packet: &[u8]) {
        unsafe {
            let token = (&*core::ptr::addr_of!(HANDLE))
                .as_ref()
                .map_or(0, |h| h.token());
            (*core::ptr::addr_of_mut!(FLASH_CANDIDATE)).begin(generation, packet);
            if !(*core::ptr::addr_of_mut!(CORRELATOR)).begin(generation, packet, token) {
                record_loss(7);
                invalidate();
            }
        }
    }
    fn written(success: bool) {
        unsafe {
            let token = (&*core::ptr::addr_of!(HANDLE))
                .as_ref()
                .map_or(0, |h| h.token());
            if !(*core::ptr::addr_of_mut!(CORRELATOR)).written(success, token) {
                record_loss(8);
                invalidate();
            } else {
                (*core::ptr::addr_of_mut!(FLASH_CANDIDATE)).written(success, token);
            }
        }
    }
    fn abort(_: u8, _: u8) {
        record_loss(3);
        let mut safe = false;
        privileged_pump::ccid_when_output_idle(|| unsafe {
            let correlator = &mut *core::ptr::addr_of_mut!(CORRELATOR);
            let handle = (&*core::ptr::addr_of!(HANDLE)).as_ref();
            if correlator.can_cancel_quiescent() && handle.is_some_and(|h| h.completed_and_idle()) {
                correlator.reset();
                (*core::ptr::addr_of_mut!(FLASH_CANDIDATE)).revoke();
                safe = true;
            }
        });
        if !safe {
            invalidate();
        }
    }
    fn reset() {
        record_loss(4);
        invalidate();
        unsafe {
            (*core::ptr::addr_of_mut!(CORRELATOR)).reset();
            (*core::ptr::addr_of_mut!(FLASH_CANDIDATE)).reset();
        }
    }
    fn bus_reset() {
        unsafe {
            let acked = core::ptr::addr_of_mut!(ACKED_RESET_EPOCH);
            let epoch = (&*core::ptr::addr_of!(HANDLE)).as_ref().and_then(|handle| handle.acknowledge_reset(*acked));
            if !accept_reset_epoch(&mut *acked, epoch) {
                record_loss(6);
                invalidate();
            } else {
                record_loss(5);
            }
            (*core::ptr::addr_of_mut!(CORRELATOR)).reset();
            (*core::ptr::addr_of_mut!(FLASH_CANDIDATE)).reset();
        }
    }


    pub fn status(
        generation: u32,
        slot: u8,
        sequence: u8,
    ) -> Option<(Observation, F411WriteStatus)> {
        critical_section::with(|_| unsafe {
            if generation != super::generation() {
                return None;
            }
            let observation =
                (*core::ptr::addr_of!(CORRELATOR)).observation(generation, slot, sequence)?;
            let handle = (&*core::ptr::addr_of!(HANDLE)).as_ref()?;
            let status = handle.status(observation.token);
            if status == F411WriteStatus::Invalid {
                record_loss(9);
                invalidate();
                return None;
            }
            Some((observation, status))
        })
    }

    pub fn ticket() -> Option<Ticket> {
        critical_section::with(|_| unsafe { (*core::ptr::addr_of!(FLASH_CANDIDATE)).ticket() })
    }

    pub fn fido_bus_pending() -> bool {
        critical_section::with(|_| unsafe {
            (&*core::ptr::addr_of!(HANDLE))
                .as_ref()
                .is_none_or(|handle| handle.pending_bus_input())
        })
    }

    pub fn require_fresh_extension() -> bool {
        manekey::transport::usb::embassy::privileged_pump::ccid_when_output_idle(|| unsafe {
            (*core::ptr::addr_of_mut!(FLASH_CANDIDATE)).queued();
        })
    }

    pub fn start<T>(ticket: Ticket, action: impl FnOnce() -> T) -> Option<T> {
        super::pump();
        critical_section::with(|_| unsafe {
            if manekey::transport::usb::embassy::privileged_pump::ccid_input_pending() {
                record_loss(10);
                (*core::ptr::addr_of_mut!(FLASH_CANDIDATE)).revoke();
                return None;
            }
            let handle = (&*core::ptr::addr_of!(HANDLE)).as_ref()?;
            if handle.pending_bus_input() {

                (*core::ptr::addr_of_mut!(FLASH_CANDIDATE)).queued();
                return None;
            }
            let token = handle.token();
            match (*core::ptr::addr_of!(FLASH_CANDIDATE)).extension_token() {
                None => return None,
                Some(expected) if expected != token => {
                    record_loss(12);
                    invalidate();
                    return None;
                }
                Some(_) => {}
            }
            let status = match handle.status(token) {
                F411WriteStatus::XfrcObserved => TransferStatus::Complete,
                F411WriteStatus::Invalid => {
                    record_loss(13);
                    invalidate();
                    return None;
                }
                _ => TransferStatus::Pending,
            };
            let generation = super::generation();


            let accepted = (*core::ptr::addr_of_mut!(FLASH_CANDIDATE))
                .take_status(ticket, generation, token, status);




            accepted.then(action)
        })
    }
}
#[cfg(feature = "f411-otg-ccid-tracking")]
pub use tracking::fido_bus_pending;
#[cfg(feature = "f411-otg-ccid-tracking")]
pub use tracking::require_fresh_extension as ccid_flash_require_fresh_extension;
#[cfg(feature = "f411-otg-ccid-tracking")]
pub use tracking::status as ccid_tracking_status;
#[cfg(feature = "f411-otg-ccid-tracking")]
pub use tracking::{start as ccid_flash_candidate_start, ticket as ccid_flash_candidate_ticket};


#[cfg(feature = "f411-otg-ccid-tracking")]
fn start_tracked<D: embassy_usb::driver::Driver<'static> + 'static>(
    driver: D,
    setup: fn(&D::EndpointIn) -> manekey::transport::usb::embassy::privileged_pump::CcidTrackingHooks,
) {




    manekey::transport::usb::embassy::privileged_pump::start_with_ccid_tracking(
        driver,
        if cfg!(any()                                    ) { "ManeKey F411 standalone setup unqualified" } else if cfg!(feature = "f411-standalone-setup") { "ManeKey F411 standalone" } else { "ManeKey F411 MPU experimental" },
        "stm32f411-p0",
        if cfg!(feature = "mpu-privileged-ccid-owner-link-probe") { 1034 } else { 4108 },
        setup,
    );
}
pub fn start<D>(driver: D)
where
    D: embassy_usb::driver::Driver<
            'static,
            EndpointIn = <usb::Driver<'static, peripherals::USB_OTG_FS> as embassy_usb::driver::Driver<'static>>::EndpointIn,
        > + 'static,
{
    #[cfg(feature = "f411-otg-ccid-tracking")]
    start_tracked(driver, tracking::setup);
    #[cfg(all(
        feature = "mpu-apdu-layout-probe",
        not(feature = "f411-otg-ccid-tracking")
    ))]
    manekey::transport::usb::embassy::privileged_pump::start_with_ccid_max(
        driver,
        "ManeKey F411 MPU experimental",
        "stm32f411-p0",
        if cfg!(feature = "mpu-privileged-ccid-owner-link-probe") {
            1034
        } else {
            4108
        },
    );
    #[cfg(not(feature = "mpu-apdu-layout-probe"))]
    manekey::transport::usb::embassy::privileged_pump::start(
        driver,
        "ManeKey F411 MPU experimental",
        "stm32f411-p0",
    );
}
