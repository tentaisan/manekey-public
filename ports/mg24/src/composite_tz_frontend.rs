


#[cfg(all(feature = "composite-tz-ns-local-ble-offline", feature = "composite-tz-owner-offline"))]
compile_error!("local NS BLE and Secure owner require separate images");
use crate::ble_event::NormalizedEvent;
use crate::ble_gatt::Handles;
use crate::composite_tz_flow::{EventFlow, EventOperations};
pub use crate::composite_tz_flow::{EventPollError, EventReceipt, EventStep};
use core::sync::atomic::{AtomicBool, Ordering};
use manekey::boundary::{
    arm_apdu_gateway::{ArmApduGatewaySized, ArmApduWorkspaceSized, ArmNscApduGate},
    arm_gateway::{ArmGatewaySharedBuffers, ArmSharedGatewayBackend},
};

pub const APDU_REQUEST: usize = crate::composite_uart::BOUNDARY_APDU_REQUEST_BYTES;
pub const APDU_RESPONSE: usize = crate::composite_uart::BOUNDARY_APDU_RESPONSE_BYTES;


#[repr(C)]
pub struct SharedWorkspaces {
    ctap: ArmGatewaySharedBuffers,
    apdu: ArmApduWorkspaceSized<APDU_REQUEST, APDU_RESPONSE>,
}

impl SharedWorkspaces {
    pub const fn new() -> Self {
        Self {
            ctap: ArmGatewaySharedBuffers::new(),
            apdu: ArmApduWorkspaceSized::new(),
        }
    }
}

impl Default for SharedWorkspaces {
    fn default() -> Self {
        Self::new()
    }
}

pub type Session<'a, 'b> = crate::composite_uart::BackendSession<
    'a,
    'b,
    ArmSharedGatewayBackend<'a>,
    ArmApduGatewaySized<'a, ArmNscApduGate, APDU_REQUEST, APDU_RESPONSE>,
    APDU_RESPONSE,
>;

unsafe extern "C" {
    fn manekey_mg24_tz_ctap(descriptor: u32) -> u32;
    fn manekey_mg24_tz_apdu(descriptor: u32) -> u32;
    fn manekey_mg24_tz_ble_event(destination: u32) -> u32;
    fn manekey_mg24_tz_ble_pump() -> u32;
    fn manekey_mg24_tz_ble_notify(descriptor: u32) -> u32;
    fn manekey_mg24_tz_clock() -> u64;
    fn manekey_mg24_tz_ble_receipt(generation: u32, low: u32, high: u32, result: u32) -> u32;
}

static CLOCK_ACTIVE: AtomicBool = AtomicBool::new(false);
static mut LAST_CLOCK_MS: u64 = 0;



pub fn linked_clock_ms() -> u64 {
    if CLOCK_ACTIVE.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        loop { core::hint::spin_loop(); }
    }
    let value = unsafe { manekey_mg24_tz_clock() };
    let previous = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(LAST_CLOCK_MS)) };
    if value == u64::MAX || value < previous {
        loop { core::hint::spin_loop(); }
    }
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(LAST_CLOCK_MS), value); }
    CLOCK_ACTIVE.store(false, Ordering::Release);
    value
}








#[cfg(feature = "composite-tz-ns-local-ble-offline")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_tz_ble_clock_sample(
    ticks: *mut u64, cycles: *mut u32, frequency: *mut u32,
) -> i32 {
    if ticks.is_null() || cycles.is_null() || frequency.is_null() { return 0; }
    #[cfg(not(feature = "composite-tz-ns-irq-offline"))]
    let demcr = unsafe { core::ptr::read_volatile(0xe000_edfc as *const u32) };
    #[cfg(not(feature = "composite-tz-ns-irq-offline"))]
    let dwt = unsafe { &*cortex_m::peripheral::DWT::PTR };
    #[cfg(not(feature = "composite-tz-ns-irq-offline"))]
    let control = dwt.ctrl.read();
    #[cfg(not(feature = "composite-tz-ns-irq-offline"))]
    if demcr & (1 << 24) == 0 || control & 1 == 0 || control & ((1 << 23) | (1 << 25)) != 0 {
        return 0;
    }
    let value = linked_clock_ms();
    #[cfg(not(feature = "composite-tz-ns-irq-offline"))]
    let cycle = dwt.cyccnt.read();
    #[cfg(feature = "composite-tz-ns-irq-offline")]
    let cycle = {
        unsafe extern "C" { fn manekey_mg24_tz_ns_cycles() -> u64; }
        let sample = unsafe { manekey_mg24_tz_ns_cycles() };
        if sample > u64::from(u32::MAX) { return 0; }
        sample as u32
    };
    unsafe { ticks.write(value); cycles.write(cycle); frequency.write(1000); }
    1
}


#[repr(C, align(4))]
pub struct EventBuffer {
    metadata: NormalizedEvent,
    payload: [u8; 255],
    padding: u8,
    ticket: [u32; 3],
    handles: Handles,
}

const _: () = assert!(core::mem::offset_of!(EventBuffer, payload) == 16);
const _: () = assert!(core::mem::offset_of!(EventBuffer, ticket) == 272);
const _: () = assert!(core::mem::offset_of!(EventBuffer, handles) == 284);
const _: () = assert!(core::mem::size_of::<EventBuffer>() == 296);

impl EventBuffer {
    pub const fn new() -> Self {
        Self {
            metadata: NormalizedEvent {
                id: 0,
                attribute: 0,
                offset: 0,
                reason: 0,
                length: 0,
                connection: 0,
                opcode: 0,
                reserved: [0; 2],
            },
            payload: [0; 255],
            padding: 0,
            ticket: [0; 3],
            handles: Handles {
                service: 0,
                attributes: [0; 4],
            },
        }
    }






    pub unsafe fn poll(
        &mut self,
    ) -> Result<Option<(NormalizedEvent, &[u8], [u32; 3], Handles)>, EventPollError> {
        let pointer = u32::try_from(core::ptr::from_mut(&mut *self) as usize)
            .map_err(|_| EventPollError::Rejected)?;
        match unsafe { manekey_mg24_tz_ble_event(pointer) } {
            manekey::security::trusted_status::OK => {
                let metadata = self.metadata;
                let length = usize::from(metadata.length);
                if metadata.reserved != [0; 2]
                    || length > self.payload.len()
                    || self.ticket[0] == 0
                    || (self.ticket[1] == 0 && self.ticket[2] == 0)
                {
                    return Err(EventPollError::InvalidData);
                }
                Ok(Some((
                    metadata,
                    &self.payload[..length],
                    self.ticket,
                    self.handles,
                )))
            }
            manekey::security::trusted_status::PROCESSING => Ok(None),
            manekey::security::trusted_status::BUSY => Err(EventPollError::Busy),
            _ => Err(EventPollError::Rejected),
        }
    }




    pub unsafe fn acknowledge(
        ticket: [u32; 3],
        result: EventReceipt,
    ) -> Result<(), EventPollError> {
        let code = match result {
            EventReceipt::Accepted => 0,
            EventReceipt::Rejected => 1,
            EventReceipt::Handled => 2,
        };
        match unsafe { manekey_mg24_tz_ble_receipt(ticket[0], ticket[1], ticket[2], code) } {
            manekey::security::trusted_status::OK => Ok(()),
            manekey::security::trusted_status::BUSY => Err(EventPollError::Busy),
            _ => Err(EventPollError::Rejected),
        }
    }
}

impl Default for EventBuffer {
    fn default() -> Self {
        Self::new()
    }
}



pub struct EventReceiver {
    buffer: EventBuffer,
    flow: EventFlow,
}

struct ReceiverOperations<'a, 'b, 'c> {
    buffer: &'a mut EventBuffer,
    session: &'a mut Session<'b, 'c>,
}
impl EventOperations for ReceiverOperations<'_, '_, '_> {
    fn pump(&mut self) -> Result<bool, EventPollError> {
        match unsafe { manekey_mg24_tz_ble_pump() } {
            manekey::security::trusted_status::OK => Ok(true),
            manekey::security::trusted_status::PROCESSING => Ok(false),
            manekey::security::trusted_status::BUSY => Err(EventPollError::Busy),
            _ => Err(EventPollError::Rejected),
        }
    }
    fn receive(&mut self) -> Result<Option<([u32; 3], EventReceipt)>, EventPollError> {
        use crate::ble_link::Delivery;
        let Some((event, payload, ticket, handles)) = (unsafe { self.buffer.poll() })? else {
            return Ok(None);
        };
        let receipt = match self.session.ble_event(event, payload, handles) {
            Delivery::WriteAccepted => EventReceipt::Accepted,
            Delivery::Rejected => EventReceipt::Rejected,
            Delivery::Ignored | Delivery::StateChanged => EventReceipt::Handled,
        };
        Ok(Some((ticket, receipt)))
    }
    fn acknowledge(
        &mut self,
        ticket: [u32; 3],
        receipt: EventReceipt,
    ) -> Result<(), EventPollError> {
        unsafe { EventBuffer::acknowledge(ticket, receipt) }
    }
}

impl EventReceiver {
    pub const fn new() -> Self {
        Self {
            buffer: EventBuffer::new(),
            flow: EventFlow::new(),
        }
    }







    pub unsafe fn step(
        &mut self,
        session: &mut Session<'_, '_>,
    ) -> Result<EventStep, EventPollError> {
        self.flow.step(&mut ReceiverOperations {
            buffer: &mut self.buffer,
            session,
        })
    }
}

impl Default for EventReceiver {
    fn default() -> Self {
        Self::new()
    }
}

pub use crate::local_ble::{LocalBle, LocalSdkBle};



pub struct LocalFrontendPump {
    buffer: EventBuffer,
    uart: crate::composite_uart_pump::Pump,
    #[cfg(feature = "composite-tz-ns-local-ble-offline")]
    keepalive_rate: manekey::transport::ble::BleKeepaliveRate,
    stopped: bool,
}

#[derive(Debug)]
pub enum LocalFrontendError<B, U> {
    Ble(B),
    MalformedEvent,
    Notification(crate::ble_session::PumpError<B>),
    Uart(crate::composite_uart_pump::PumpError<U>),
    #[cfg(feature = "composite-tz-ns-local-ble-offline")]
    Scope(crate::radio_pause::Error),
    Stopped,
}



















































impl LocalFrontendPump {
    pub const fn new() -> Self {
        Self {
            buffer: EventBuffer::new(),
            uart: crate::composite_uart_pump::Pump::new(),
            #[cfg(feature = "composite-tz-ns-local-ble-offline")]
            keepalive_rate: manekey::transport::ble::BleKeepaliveRate::new(),
            stopped: false,
        }
    }











    pub unsafe fn step<B: LocalBle, I: crate::composite_uart_pump::Io>(
        &mut self,
        session: &mut Session<'_, '_>,
        ble: &mut B,
        io: &mut I,
    ) -> Result<bool, LocalFrontendError<B::Error, I::Error>> {
        use crate::ble_link::Delivery;
        if self.stopped {
            return Err(LocalFrontendError::Stopped);
        }

        self.stopped = true;
        let available = ble.poll(&mut self.buffer.metadata, &mut self.buffer.payload, &mut self.buffer.handles)
            .map_err(LocalFrontendError::Ble)?;
        if available {
            let event = self.buffer.metadata;
            let length = usize::from(event.length);
            if event.reserved != [0; 2] || length > self.buffer.payload.len() {
                return Err(LocalFrontendError::MalformedEvent);
            }
            let result = match session.ble_event(event, &self.buffer.payload[..length], self.buffer.handles) {
                Delivery::WriteAccepted => EventReceipt::Accepted,
                Delivery::Rejected => EventReceipt::Rejected,
                Delivery::Ignored | Delivery::StateChanged => EventReceipt::Handled,
            };
            ble.complete(event, result).map_err(LocalFrontendError::Ble)?;
        }
        session.ble_pump(|bytes| ble.notify(bytes)).map_err(LocalFrontendError::Notification)?;
        if let Err(error) = self.uart.step(session, io) {


            if matches!(error, crate::composite_uart_pump::PumpError::DrainRequired) {
                self.stopped = false;
            }
            return Err(LocalFrontendError::Uart(error));
        }
        self.stopped = false;
        Ok(available)
    }




    pub unsafe fn resume_uart_after_drain(
        &mut self,
        session: &mut Session<'_, '_>,
    ) -> Result<(), crate::composite_uart::Error> {
        if self.stopped { return Err(crate::composite_uart::Error::Busy); }
        self.uart.resume_after_drain(session)
    }













    #[cfg(feature = "composite-tz-ns-local-ble-offline")]
    pub unsafe fn step_scoped<B, I, C, T, F>(
        &mut self,
        session: &mut Session<'_, '_>,
        ble: &mut B,
        io: &mut I,
        executor: &crate::sdk_storage::Executor<'_, C, T, F>,
    ) -> Result<bool, LocalFrontendError<B::Error, I::Error>>
    where
        B: LocalBle,
        I: crate::composite_uart_pump::Io,
        C: crate::radio_pause::Control,
        T: Fn() -> u32,
        F: FnMut() -> bool,
    {
        use crate::ble_link::Delivery;


        if self.stopped { return Err(LocalFrontendError::Stopped); }
        self.stopped = true;
        let available = ble.poll(&mut self.buffer.metadata, &mut self.buffer.payload, &mut self.buffer.handles)
            .map_err(LocalFrontendError::Ble)?;
        if available {
            let event = self.buffer.metadata;
            let length = usize::from(event.length);
            if event.reserved != [0; 2] || length > self.buffer.payload.len() {
                return Err(LocalFrontendError::MalformedEvent);
            }
            let payload = &self.buffer.payload[..length];
            let delivery = session.ble_event(event, payload, self.buffer.handles);
            let result = match delivery {
                Delivery::WriteAccepted => EventReceipt::Accepted,
                Delivery::Rejected => EventReceipt::Rejected,
                Delivery::Ignored | Delivery::StateChanged => EventReceipt::Handled,
            };
            ble.complete(event, result).map_err(LocalFrontendError::Ble)?;
            if delivery == Delivery::StateChanged
                || (delivery == Delivery::WriteAccepted
                    && payload.first().is_some_and(|byte| byte & 0x80 != 0))
            {
                self.keepalive_rate.reset();
            }
        }
        session.settle_ble_generation_if_shared_idle();
        let mut notify = |bytes: &[u8]| {
            self.keepalive_rate
                .forward(linked_clock_ms(), bytes, |fragment| ble.notify(fragment))
        };









        let flushed = false;
        if !flushed && session.ble_needs_stage() {

            let staged = unsafe { executor.run(|| session.ble_stage()) }
                .map_err(LocalFrontendError::Scope)?
                .map_err(|error| LocalFrontendError::Notification(crate::ble_session::PumpError::Protocol(error)))?;




            let sent = staged.flush(&mut notify);


            sent
                .map_err(|error| LocalFrontendError::Notification(crate::ble_session::PumpError::Transmit(error)))?;
        }
        let ready = self.uart.needs_service(io) || session.uart_needs_poll();
        if ready {

            let result = unsafe { executor.run(|| self.uart.step(session, io)) }
                .map_err(LocalFrontendError::Scope)?;





            if let Err(error) = result {
                if matches!(error, crate::composite_uart_pump::PumpError::DrainRequired) { self.stopped = false; }
                return Err(LocalFrontendError::Uart(error));
            }
        }
        self.stopped = false;
        Ok(available)
    }
}

impl Default for LocalFrontendPump {
    fn default() -> Self { Self::new() }
}












#[cfg(feature = "composite-tz-ns-local-ble-offline")]
pub unsafe fn run_local_candidate<C, T, F, I, D>(
    session: &mut Session<'_, '_>,
    io: &mut I,
    gate: &crate::storage_epoch::Gate<T>,
    pause: &mut crate::radio_pause::Pause<C>,
    budget: u32,
    completion: F,
    mut drain: D,
    stop: fn() -> !,
) -> !
where
    C: crate::radio_pause::Control,
    T: Fn() -> u32,
    F: FnMut() -> bool,
    I: crate::composite_uart_pump::Io,
    D: FnMut(&mut I) -> bool,
{






    unsafe extern "C" {
        fn manekey_mg24_tz_pskey(descriptor: u32) -> u32;
        fn manekey_mg24_tz_rng(descriptor: u32) -> u32;
        fn manekey_mg24_tz_ns_ble_owner() -> *mut core::ffi::c_void;
        fn manekey_mg24_tz_ns_ble_boot(
            pskey: unsafe extern "C" fn(u32) -> u32,
            rng: unsafe extern "C" fn(u32) -> u32,
            execute: crate::sdk_storage::Callback,
            owner: *mut core::ffi::c_void,
        ) -> i32;
    }
    let executor = unsafe { crate::sdk_storage::Executor::new(gate, pause, budget, completion) };
    unsafe {
        executor.with_callback(|execute, owner| {
            if manekey_mg24_tz_ns_ble_boot(manekey_mg24_tz_pskey, manekey_mg24_tz_rng, execute, owner) != 1 {


                stop();
            }
            let Some(mut ble) = LocalSdkBle::new(manekey_mg24_tz_ns_ble_owner()) else {


                stop()
            };
            let mut frontend = LocalFrontendPump::new();
            loop {
                match frontend.step_scoped(session, &mut ble, io, &executor) {
                    Ok(_) => {}
                    Err(LocalFrontendError::Uart(crate::composite_uart_pump::PumpError::DrainRequired)) => {
                        if !drain(io) || frontend.resume_uart_after_drain(session).is_err() {


                            stop();
                        }
                    }
                    Err(error) => {



                        let _ = error;
                        stop()
                    },
                }
            }
        })
    }
}




#[cfg(feature = "composite-tz-ns-local-ble-offline")]
pub fn linked_completion_candidate() -> bool {
    unsafe extern "C" { fn manekey_mg24_tz_completion() -> u32; }
    unsafe { manekey_mg24_tz_completion() == 1 }
}


#[repr(C, align(4))]
pub struct NotificationSender {
    length: u32,
    bytes: [u8; 64],
    fault: bool,
}

const _: () = assert!(core::mem::offset_of!(NotificationSender, bytes) == 4);
const _: () = assert!(core::mem::offset_of!(NotificationSender, fault) == 68);

impl NotificationSender {
    pub const fn new() -> Self {
        Self {
            length: 0,
            bytes: [0; 64],
            fault: false,
        }
    }





    pub unsafe fn send(&mut self, bytes: &[u8]) -> Result<bool, EventPollError> {
        if self.fault || bytes.is_empty() || bytes.len() > self.bytes.len() {
            self.fault = true;
            return Err(EventPollError::Rejected);
        }
        self.length = bytes.len() as u32;
        self.bytes[..bytes.len()].copy_from_slice(bytes);
        let pointer = match u32::try_from(core::ptr::from_mut(&mut *self) as usize) {
            Ok(pointer) => pointer,
            Err(_) => {
                self.fault = true;
                return Err(EventPollError::Rejected);
            }
        };
        match unsafe { manekey_mg24_tz_ble_notify(pointer) } {
            manekey::security::trusted_status::OK => Ok(true),
            manekey::security::trusted_status::BUSY
            | manekey::security::trusted_status::PROCESSING => Ok(false),
            _ => {
                self.fault = true;
                Err(EventPollError::Rejected)
            }
        }
    }
}

impl Default for NotificationSender {
    fn default() -> Self {
        Self::new()
    }
}



pub struct FrontendPump {
    events: EventReceiver,
    notifications: NotificationSender,
    uart: crate::composite_uart_pump::Pump,
}

#[derive(Debug)]
pub enum FrontendError<E> {
    Event(EventPollError),
    Ble(crate::ble_session::PumpError<EventPollError>),
    Uart(crate::composite_uart_pump::PumpError<E>),
}

impl FrontendPump {
    pub const fn new() -> Self {
        Self {
            events: EventReceiver::new(),
            notifications: NotificationSender::new(),
            uart: crate::composite_uart_pump::Pump::new(),
        }
    }











    pub unsafe fn step<I: crate::composite_uart_pump::Io>(
        &mut self,
        session: &mut Session<'_, '_>,
        io: &mut I,
    ) -> Result<EventStep, FrontendError<I::Error>> {
        let event = unsafe { self.events.step(session) }.map_err(FrontendError::Event)?;
        if event == EventStep::Retry {
            return Ok(event);
        }
        session
            .ble_pump(|bytes| unsafe { self.notifications.send(bytes) })
            .map_err(FrontendError::Ble)?;
        self.uart.step(session, io).map_err(FrontendError::Uart)?;
        Ok(event)
    }








    pub unsafe fn resume_uart_after_drain(
        &mut self,
        session: &mut Session<'_, '_>,
    ) -> Result<(), crate::composite_uart::Error> {
        self.uart.resume_after_drain(session)
    }
}

impl Default for FrontendPump {
    fn default() -> Self {
        Self::new()
    }
}






#[allow(clippy::too_many_arguments)]
pub unsafe fn linked_session<'a, 'b>(
    workspaces: &'a mut SharedWorkspaces,
    reservation: &'a AtomicBool,
    hid_request: &'b mut [u8],
    hid_response: &'b mut [u8],
    ccid_request: &'b mut [u8],
    ccid_response: &'b mut [u8],
    report_clock_ms: fn() -> u64,
) -> Session<'a, 'b> {
    unsafe {
        session(
            manekey_mg24_tz_ctap as *const () as usize as u32,
            manekey_mg24_tz_apdu as *const () as usize as u32,
            workspaces,
            reservation,
            hid_request,
            hid_response,
            ccid_request,
            ccid_response,
            report_clock_ms,
        )
    }
}






#[allow(clippy::too_many_arguments)]
pub unsafe fn linked_session_in_place<'d, 'a, 'b>(
    destination: &'d mut core::mem::MaybeUninit<Session<'a, 'b>>,
    workspaces: &'a mut SharedWorkspaces,
    reservation: &'a AtomicBool,
    hid_request: &'b mut [u8],
    hid_response: &'b mut [u8],
    ccid_request: &'b mut [u8],
    ccid_response: &'b mut [u8],
    report_clock_ms: fn() -> u64,
) -> &'d mut Session<'a, 'b> {
    let ctap = unsafe { ArmSharedGatewayBackend::new(manekey_mg24_tz_ctap as *const () as usize as u32, &mut workspaces.ctap) };
    let apdu = unsafe { ArmApduGatewaySized::new(manekey_mg24_tz_apdu as *const () as usize as u32, &mut workspaces.apdu) };
    crate::composite_uart::BackendSession::init_in_place(
        destination, ctap, reservation, apdu, hid_request, hid_response,
        ccid_request, ccid_response, report_clock_ms,
    )
}









#[allow(clippy::too_many_arguments)]
pub unsafe fn session<'a, 'b>(
    ctap_entry: u32,
    apdu_entry: u32,
    workspaces: &'a mut SharedWorkspaces,
    reservation: &'a AtomicBool,
    hid_request: &'b mut [u8],
    hid_response: &'b mut [u8],
    ccid_request: &'b mut [u8],
    ccid_response: &'b mut [u8],
    report_clock_ms: fn() -> u64,
) -> Session<'a, 'b> {
    let ctap = unsafe { ArmSharedGatewayBackend::new(ctap_entry, &mut workspaces.ctap) };
    let apdu = unsafe { ArmApduGatewaySized::new(apdu_entry, &mut workspaces.apdu) };
    crate::composite_uart::BackendSession::with_backend(
        ctap,
        reservation,
        apdu,
        hid_request,
        hid_response,
        ccid_request,
        ccid_response,
        report_clock_ms,
    )
}
