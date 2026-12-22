
use crate::{
    ble_event::NormalizedEvent,
    ble_gatt::Handles,
    composite_tz_event::{Completion, Error as EventError, Event, EventSlot, MAX_PAYLOAD, Ticket},
};
use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicBool, Ordering},
};
#[cfg(target_arch = "arm")]
use manekey::{
    boundary::arm_trustzone::{
        NonsecureMemoryRange, dispatch_validated_apdu_call_bounded, read_apdu_call_bounded_in,
        read_trusted_call_in, validate_nonsecure_read_write, validate_nonsecure_readable,
    },
    security::{
        dispatch_validated_trusted_call, trusted_call_error_status, trusted_operation,
        trusted_status,
    },
};
use manekey::{
    ctaphid::trusted::TrustedBackend, frontend::apdu::ApduHandler, security::SharedMemoryRegion,
};

#[cfg(target_arch = "arm")]
const APDU_REQUEST: usize = crate::composite_uart::BOUNDARY_APDU_REQUEST_BYTES;
#[cfg(target_arch = "arm")]
const APDU_RESPONSE: usize = crate::composite_uart::BOUNDARY_APDU_RESPONSE_BYTES;

struct State<T, H, C> {
    ctap: T,
    apdu: H,
    context: C,
    events: EventSlot,
    receipt: Option<(Ticket, EventDisposition)>,
    ble: Option<SecureBleBinding>,
    uart: Option<SecureUartBinding>,
    clock: Option<SecureClockBinding>,
    clock_last_ms: Option<u64>,
    notification: [u8; 64],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventOwnerError {
    Busy,
    InvalidDestination,
    Event(EventError),
}



pub enum SourceEvent {
    Empty,
    Handled,
    Forward(NormalizedEvent, Handles),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventConsume {
    Empty,
    Handled,
    Forwarded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventDisposition {
    Accepted,
    Rejected,
    Handled,
}

pub type SecureBleSource = unsafe extern "C" fn(
    *mut core::ffi::c_void,
    *mut NormalizedEvent,
    *mut u8,
    usize,
    *mut Handles,
) -> u32;
pub type SecureBleFinish =
    unsafe extern "C" fn(*mut core::ffi::c_void, *const NormalizedEvent, u32) -> u32;
pub type SecureBleNotify = unsafe extern "C" fn(*mut core::ffi::c_void, *const u8, usize) -> u32;

#[derive(Clone, Copy)]
pub struct SecureBleBinding {
    pub context: *mut core::ffi::c_void,
    pub source: SecureBleSource,
    pub finish: SecureBleFinish,
    pub notify: SecureBleNotify,
    pub generation: u32,
}

#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm"))]
impl SecureBleBinding {








    pub unsafe fn scoped(
        adapter: *mut core::ffi::c_void,
        runtime: *mut core::ffi::c_void,
        execute: crate::sdk_storage::Callback,
        scope_owner: *mut core::ffi::c_void,
        generation: u32,
    ) -> Option<Self> {
        unsafe extern "C" {
            fn manekey_mg24_tz_ble_init(adapter: *mut core::ffi::c_void,
                runtime: *mut core::ffi::c_void, execute: crate::sdk_storage::Callback,
                scope_owner: *mut core::ffi::c_void) -> u32;
            fn manekey_mg24_tz_ble_source(context: *mut core::ffi::c_void,
                event: *mut NormalizedEvent, payload: *mut u8, capacity: usize,
                handles: *mut Handles) -> u32;
            fn manekey_mg24_tz_ble_finish(context: *mut core::ffi::c_void,
                event: *const NormalizedEvent, result: u32) -> u32;
            fn manekey_mg24_tz_ble_send(context: *mut core::ffi::c_void,
                payload: *const u8, length: usize) -> u32;
        }
        if adapter.is_null() || runtime.is_null() || scope_owner.is_null() || generation == 0 {
            return None;
        }
        if unsafe { manekey_mg24_tz_ble_init(adapter, runtime, execute, scope_owner) } != 0 {
            return None;
        }
        Some(Self { context: adapter, source: manekey_mg24_tz_ble_source,
            finish: manekey_mg24_tz_ble_finish, notify: manekey_mg24_tz_ble_send, generation })
    }
}



#[derive(Clone, Copy)]
pub struct SecureUartBinding {
    pub context: *mut core::ffi::c_void,
    pub operation: unsafe extern "C" fn(*mut core::ffi::c_void, u32) -> u32,
}

#[derive(Clone, Copy)]
pub struct SecureClockBinding {
    pub context: *mut core::ffi::c_void,
    pub millis: unsafe extern "C" fn(*mut core::ffi::c_void) -> u64,
}

pub const UART_EMPTY: u32 = 0x100;
pub const UART_FAULT: u32 = 0x101;
pub const UART_BUSY: u32 = 0x102;

fn valid_uart_command(command: u32) -> bool {
    let operation = command >> 8;
    operation <= 6 && (operation == 3 || command & 0xff == 0)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventPump {
    Idle,
    Progress,
    Pending,
}

pub const EVENT_TICKET_OFFSET: usize = 272;
pub const EVENT_HANDLES_OFFSET: usize = EVENT_TICKET_OFFSET + 12;
pub const EVENT_OUTPUT_BYTES: usize = 296;
pub const NOTIFICATION_INPUT_BYTES: usize = 68;
const _: () = assert!(core::mem::size_of::<NormalizedEvent>() == 16);
const _: () = assert!(core::mem::size_of::<NormalizedEvent>() + MAX_PAYLOAD <= EVENT_TICKET_OFFSET);
const _: () = assert!(EVENT_TICKET_OFFSET % 4 == 0);
const _: () = assert!(core::mem::size_of::<Handles>() == 10);
const _: () = assert!(core::mem::offset_of!(Handles, attributes) == 2);
const _: () = assert!(EVENT_HANDLES_OFFSET + core::mem::size_of::<Handles>() <= EVENT_OUTPUT_BYTES);

fn event_output_fits(shared: SharedMemoryRegion, destination: u32, capacity: usize) -> bool {
    capacity >= EVENT_OUTPUT_BYTES
        && destination & 3 == 0
        && destination >= shared.start
        && destination
            .checked_add(EVENT_OUTPUT_BYTES as u32)
            .is_some_and(|end| end <= shared.end)
}


pub struct SecureOwner<T, H, C> {
    active: AtomicBool,
    faulted: AtomicBool,
    shared: SharedMemoryRegion,
    state: UnsafeCell<State<T, H, C>>,
}



unsafe impl<T: Send, H: Send, C: Send> Sync for SecureOwner<T, H, C> {}

struct Guard<'a>(&'a AtomicBool);
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

struct EventConsumption<'a> {
    slot: &'a mut EventSlot,
    owner_fault: &'a AtomicBool,
    complete: bool,
}
impl Drop for EventConsumption<'_> {
    fn drop(&mut self) {
        if !self.complete {
            self.slot.poison();
            self.owner_fault.store(true, Ordering::Release);
        }
    }
}

impl<T: TrustedBackend, H: ApduHandler<C>, C> SecureOwner<T, H, C> {

    pub const fn new(shared: SharedMemoryRegion, ctap: T, apdu: H, context: C) -> Self {
        Self {
            active: AtomicBool::new(false),
            faulted: AtomicBool::new(false),
            shared,
            state: UnsafeCell::new(State {
                ctap,
                apdu,
                context,
                events: EventSlot::new(),
                receipt: None,
                ble: None,
                uart: None,
                clock: None,
                clock_last_ms: None,
                notification: [0; 64],
            }),
        }
    }

    fn enter(&self) -> Option<Guard<'_>> {
        if self.faulted.load(Ordering::Acquire) {
            return None;
        }
        let guard = self
            .active
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| Guard(&self.active))?;
        if self.faulted.load(Ordering::Acquire) {
            return None;
        }
        Some(guard)
    }

    fn unavailable(&self) -> EventOwnerError {
        if self.faulted.load(Ordering::Acquire) {
            EventOwnerError::Event(EventError::Fault)
        } else {
            EventOwnerError::Busy
        }
    }




    pub unsafe fn bind_uart(&self, binding: SecureUartBinding) -> Result<(), EventOwnerError> {
        if binding.context.is_null() {
            return Err(EventOwnerError::Event(EventError::Invalid));
        }
        let _guard = self.enter().ok_or_else(|| self.unavailable())?;
        let state = unsafe { &mut *self.state.get() };
        if state.uart.is_some() {
            return Err(EventOwnerError::Event(EventError::Busy));
        }
        state.uart = Some(binding);
        Ok(())
    }





    pub unsafe fn bind_clock(&self, binding: SecureClockBinding) -> Result<(), EventOwnerError> {
        if binding.context.is_null() { return Err(EventOwnerError::Event(EventError::Invalid)); }
        let _guard = self.enter().ok_or_else(|| self.unavailable())?;
        let state = unsafe { &mut *self.state.get() };
        if state.clock.is_some() { return Err(EventOwnerError::Event(EventError::Busy)); }
        state.clock = Some(binding);
        Ok(())
    }



    pub unsafe fn clock_millis(&self) -> u64 {
        let Some(_guard) = self.enter() else { return u64::MAX; };
        let state = unsafe { &mut *self.state.get() };
        let Some(binding) = state.clock else { return u64::MAX; };
        let value = unsafe { (binding.millis)(binding.context) };
        if value == u64::MAX || state.clock_last_ms.is_some_and(|previous| value < previous) {
            self.faulted.store(true, Ordering::Release);
            return u64::MAX;
        }
        state.clock_last_ms = Some(value);
        value
    }



    pub unsafe fn uart_operation(&self, command: u32) -> u32 {
        let Some(_guard) = self.enter() else {
            return if self.faulted.load(Ordering::Acquire) { UART_FAULT } else { UART_BUSY };
        };
        let Some(binding) = (unsafe { &*self.state.get() }).uart else {
            return UART_FAULT;
        };
        if !valid_uart_command(command) {
            return UART_FAULT;
        }
        let result = unsafe { (binding.operation)(binding.context, command) };
        if result > UART_FAULT {
            self.faulted.store(true, Ordering::Release);
            UART_FAULT
        } else {
            result
        }
    }






    pub unsafe fn bind_ble(&self, binding: SecureBleBinding) -> Result<(), EventOwnerError> {
        if binding.context.is_null() || binding.generation == 0 {
            return Err(EventOwnerError::Event(EventError::Invalid));
        }
        let _guard = self.enter().ok_or_else(|| self.unavailable())?;
        let state = unsafe { &mut *self.state.get() };
        if state.ble.is_some() {
            return Err(EventOwnerError::Event(EventError::Busy));
        }
        state
            .events
            .reset(binding.generation)
            .map_err(EventOwnerError::Event)?;
        state.ble = Some(binding);
        Ok(())
    }





    pub unsafe fn pump_ble(&self) -> Result<EventPump, EventOwnerError> {
        let binding = {
            let _guard = self.enter().ok_or_else(|| self.unavailable())?;
            let state = unsafe { &mut *self.state.get() };
            state
                .ble
                .ok_or(EventOwnerError::Event(EventError::Invalid))?
        };
        if unsafe { self.event_finish_ffi(binding.finish, binding.context) }? {
            return Ok(EventPump::Progress);
        }
        match unsafe { self.event_consume_ffi(binding.generation, binding.source, binding.context) }
        {
            Ok(EventConsume::Empty) => Ok(EventPump::Idle),
            Ok(EventConsume::Handled | EventConsume::Forwarded) => Ok(EventPump::Progress),
            Err(EventOwnerError::Event(EventError::Full | EventError::Busy)) => {
                Ok(EventPump::Pending)
            }
            Err(error) => Err(error),
        }
    }







    #[cfg(target_arch = "arm")]
    pub unsafe fn notify_ns(&self, pointer: u32) -> Result<bool, EventOwnerError> {
        let _guard = self.enter().ok_or_else(|| self.unavailable())?;
        let end = pointer.checked_add(NOTIFICATION_INPUT_BYTES as u32);
        if pointer & 3 != 0
            || pointer < self.shared.start
            || !end.is_some_and(|end| end <= self.shared.end)
            || !unsafe {
                validate_nonsecure_readable(
                    NonsecureMemoryRange {
                        start: self.shared.start,
                        end: self.shared.end,
                    },
                    pointer,
                    NOTIFICATION_INPUT_BYTES,
                )
            }
        {
            return Err(EventOwnerError::InvalidDestination);
        }
        let state = unsafe { &mut *self.state.get() };
        if !state.events.available().map_err(EventOwnerError::Event)? {
            return Err(EventOwnerError::Busy);
        }
        let binding = state
            .ble
            .ok_or(EventOwnerError::Event(EventError::Invalid))?;
        let length = unsafe { core::ptr::read_volatile(pointer as *const u32) } as usize;
        if length == 0 || length > 64 {
            return Err(EventOwnerError::InvalidDestination);
        }
        for (index, byte) in state.notification[..length].iter_mut().enumerate() {
            *byte = unsafe { core::ptr::read_volatile((pointer as *const u8).add(4 + index)) };
        }
        match unsafe { (binding.notify)(binding.context, state.notification.as_ptr(), length) } {
            0 => {
                zeroize::Zeroize::zeroize(&mut state.notification);
                Ok(true)
            }
            1 => {
                zeroize::Zeroize::zeroize(&mut state.notification);
                Ok(false)
            }
            _ => {
                state.events.poison();
                self.faulted.store(true, Ordering::Release);
                Err(EventOwnerError::Event(EventError::Fault))
            }
        }
    }




    pub fn event_reset(&self, generation: u32) -> Result<(), EventOwnerError> {
        let _guard = self.enter().ok_or_else(|| self.unavailable())?;
        let state = unsafe { &mut *self.state.get() };
        state
            .events
            .reset(generation)
            .map_err(EventOwnerError::Event)
    }
























    pub fn event_consume<F>(
        &self,
        generation: u32,
        source: F,
    ) -> Result<EventConsume, EventOwnerError>
    where
        F: FnOnce(&mut [u8; MAX_PAYLOAD]) -> Result<SourceEvent, ()>,
    {
        let _guard = self.enter().ok_or_else(|| self.unavailable())?;
        let state = unsafe { &mut *self.state.get() };
        state
            .events
            .admit(generation)
            .map_err(EventOwnerError::Event)?;
        let mut reservation = EventConsumption {
            slot: &mut state.events,
            owner_fault: &self.faulted,
            complete: false,
        };
        let mut payload = zeroize::Zeroizing::new([0u8; MAX_PAYLOAD]);
        let (event, handles) = match source(&mut payload) {
            Ok(SourceEvent::Forward(event, handles)) => (event, handles),
            Ok(SourceEvent::Empty) => {
                reservation.complete = true;
                return Ok(EventConsume::Empty);
            }
            Ok(SourceEvent::Handled) => {
                reservation.complete = true;
                return Ok(EventConsume::Handled);
            }
            Err(()) => return Err(EventOwnerError::Event(EventError::Fault)),
        };
        let len = usize::from(event.length);
        if len > MAX_PAYLOAD
            || reservation
                .slot
                .push_with_handles(generation, event, &payload[..len], handles)
                .is_err()
        {
            return Err(EventOwnerError::Event(EventError::Fault));
        }
        reservation.complete = true;
        Ok(EventConsume::Forwarded)
    }





    pub unsafe fn event_consume_ffi(
        &self,
        generation: u32,
        source: SecureBleSource,
        context: *mut core::ffi::c_void,
    ) -> Result<EventConsume, EventOwnerError> {
        if context.is_null() {
            return Err(EventOwnerError::Event(EventError::Invalid));
        }
        self.event_consume(generation, |payload| {
            let mut event = NormalizedEvent::default();
            let mut handles = Handles::default();
            match unsafe {
                source(
                    context,
                    &mut event,
                    payload.as_mut_ptr(),
                    payload.len(),
                    &mut handles,
                )
            } {
                0 => Ok(SourceEvent::Empty),
                1 => Ok(SourceEvent::Handled),
                2 => Ok(SourceEvent::Forward(event, handles)),
                _ => Err(()),
            }
        })
    }

    pub fn event_claim(&self) -> Result<Option<Event>, EventOwnerError> {
        let _guard = self.enter().ok_or_else(|| self.unavailable())?;
        let state = unsafe { &mut *self.state.get() };
        state.events.claim().map_err(EventOwnerError::Event)
    }

    pub fn event_complete(
        &self,
        ticket: Ticket,
        completion: Completion,
    ) -> Result<(), EventOwnerError> {
        let _guard = self.enter().ok_or_else(|| self.unavailable())?;
        let state = unsafe { &mut *self.state.get() };
        let result = state.events.complete(ticket, completion);
        if matches!(result, Err(EventError::Fault)) {
            self.faulted.store(true, Ordering::Release);
        }
        result.map_err(EventOwnerError::Event)
    }



    pub fn event_acknowledge(
        &self,
        ticket: Ticket,
        result: EventDisposition,
    ) -> Result<(), EventOwnerError> {
        let _guard = self.enter().ok_or_else(|| self.unavailable())?;
        let state = unsafe { &mut *self.state.get() };
        if state.receipt.is_some() {
            return Err(EventOwnerError::Event(EventError::Busy));
        }
        state
            .events
            .claimed(ticket)
            .map_err(EventOwnerError::Event)?;
        state.receipt = Some((ticket, result));
        Ok(())
    }




    pub fn event_finish<F>(&self, finish: F) -> Result<bool, EventOwnerError>
    where
        F: FnOnce(NormalizedEvent, EventDisposition) -> Result<(), ()>,
    {
        let _guard = self.enter().ok_or_else(|| self.unavailable())?;
        let state = unsafe { &mut *self.state.get() };
        let Some((ticket, result)) = state.receipt else {
            return Ok(false);
        };
        let mut reservation = EventConsumption {
            slot: &mut state.events,
            owner_fault: &self.faulted,
            complete: false,
        };
        let event = reservation
            .slot
            .claimed(ticket)
            .map_err(EventOwnerError::Event)?;
        finish(event.metadata(), result).map_err(|()| EventOwnerError::Event(EventError::Fault))?;
        reservation
            .slot
            .complete(ticket, Completion::Delivered)
            .map_err(EventOwnerError::Event)?;
        reservation.complete = true;
        state.receipt = None;
        Ok(true)
    }





    pub unsafe fn event_finish_ffi(
        &self,
        finish: SecureBleFinish,
        context: *mut core::ffi::c_void,
    ) -> Result<bool, EventOwnerError> {
        if context.is_null() {
            return Err(EventOwnerError::Event(EventError::Invalid));
        }
        self.event_finish(|event, result| {
            let code = match result {
                EventDisposition::Accepted => 0,
                EventDisposition::Rejected => 1,
                EventDisposition::Handled => 2,
            };
            if unsafe { finish(context, &event, code) } == 0 {
                Ok(())
            } else {
                Err(())
            }
        })
    }










    #[cfg(target_arch = "arm")]
    pub unsafe fn event_deliver_ns(
        &self,
        destination: u32,
        capacity: usize,
    ) -> Result<bool, EventOwnerError> {
        let _guard = self.enter().ok_or_else(|| self.unavailable())?;
        if !event_output_fits(self.shared, destination, capacity)
            || !unsafe {
                validate_nonsecure_read_write(
                    NonsecureMemoryRange {
                        start: self.shared.start,
                        end: self.shared.end,
                    },
                    destination,
                    EVENT_OUTPUT_BYTES,
                )
            }
        {
            return Err(EventOwnerError::InvalidDestination);
        }
        let state = unsafe { &mut *self.state.get() };
        let Some(event) = state.events.claim().map_err(EventOwnerError::Event)? else {
            return Ok(false);
        };
        let payload = destination as *mut u8;
        for (index, byte) in event.payload().iter().copied().enumerate() {
            unsafe {
                core::ptr::write_volatile(
                    payload.add(core::mem::size_of::<NormalizedEvent>() + index),
                    byte,
                )
            };
        }
        for (index, word) in event.ticket.words().into_iter().enumerate() {
            unsafe {
                core::ptr::write_volatile(
                    (destination as *mut u32).add(EVENT_TICKET_OFFSET / 4 + index),
                    word,
                )
            };
        }
        let handles = event.handles();
        for (index, value) in core::iter::once(handles.service)
            .chain(handles.attributes)
            .enumerate()
        {
            unsafe {
                core::ptr::write_volatile(
                    (destination as *mut u16).add(EVENT_HANDLES_OFFSET / 2 + index),
                    value,
                )
            };
        }
        cortex_m::asm::dmb();
        unsafe { core::ptr::write_volatile(destination as *mut NormalizedEvent, event.metadata()) };
        cortex_m::asm::dmb();
        Ok(true)
    }




    #[cfg(target_arch = "arm")]
    pub unsafe fn ctap(&self, descriptor: u32) -> u32 {
        let Some(_guard) = self.enter() else {
            return if self.faulted.load(Ordering::Acquire) {
                trusted_status::INVALID_RESPONSE
            } else {
                trusted_status::BUSY
            };
        };
        let validated = match unsafe { read_trusted_call_in(self.shared, descriptor) } {
            Ok(value) => value,
            Err(error) => return trusted_call_error_status(error),
        };
        let state = unsafe { &mut *self.state.get() };
        if state.apdu.owns_pending(&state.context)
            && matches!(
                validated.descriptor.status,
                trusted_operation::SUBMIT_CBOR | trusted_operation::SUBMIT_U2F
            )
        {
            return trusted_status::BUSY;
        }
        unsafe {
            dispatch_validated_trusted_call(descriptor, validated.descriptor, &mut state.ctap)
        }
    }



    #[cfg(target_arch = "arm")]
    pub unsafe fn apdu(&self, descriptor: u32) -> u32 {
        let Some(_guard) = self.enter() else {
            return if self.faulted.load(Ordering::Acquire) {
                trusted_status::INVALID_RESPONSE
            } else {
                trusted_status::BUSY
            };
        };
        let validated = match unsafe {
            read_apdu_call_bounded_in::<{ APDU_REQUEST as u32 }, { APDU_RESPONSE as u32 }>(
                self.shared,
                descriptor,
            )
        } {
            Ok(value) => value,
            Err(error) => return trusted_call_error_status(error),
        };
        let state = unsafe { &mut *self.state.get() };
        if state.ctap.is_busy() && validated.descriptor.status == trusted_operation::APDU_SUBMIT {
            return trusted_status::BUSY;
        }
        unsafe {
            dispatch_validated_apdu_call_bounded::<APDU_REQUEST, APDU_RESPONSE, _, _>(
                descriptor,
                validated.descriptor,
                &mut state.apdu,
                &mut state.context,
            )
        }
    }
}
