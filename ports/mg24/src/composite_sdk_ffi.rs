

use crate::{ble_event::NormalizedEvent, ble_gatt::Handles};
use core::{
    ffi::c_void,
    sync::atomic::{AtomicBool, Ordering},
};

pub type Deliver = unsafe extern "C" fn(
    *mut c_void,
    *const NormalizedEvent,
    *const u8,
    usize,
    *const Handles,
) -> u32;
pub type Tick = unsafe extern "C" fn(*mut c_void, u8, u16) -> u32;
pub type Turn = unsafe extern "C" fn(*mut c_void, u64) -> u32;
#[cfg(feature = "composite-rtos-candidate")]
type Claim = unsafe extern "C" fn(*mut c_void, *mut crate::composite_rtos_notification::Packet) -> u32;
#[cfg(feature = "composite-rtos-candidate")]
type Complete = unsafe extern "C" fn(*mut c_void, *const crate::composite_rtos_notification::Ticket, u32) -> u32;
const REJECT: u32 = 0x21;

pub struct Table {
    context: *mut c_void,
    deliver: Deliver,
    tick: Tick,
    turn: Turn,
    #[cfg(feature = "composite-rtos-candidate")]
    claim: Option<Claim>,
    #[cfg(feature = "composite-rtos-candidate")]
    complete: Option<Complete>,
    active: AtomicBool,
    poisoned: AtomicBool,
}



#[cfg(feature = "composite-msc-candidate")]
pub struct BackendOwner<'a, 'b, B: manekey::ctaphid::trusted::TrustedBackend, A, I, const N: usize = 512> {
    runtime: crate::composite_direct::BackendRuntime<'a, 'b, B, A, I, N>,
    clock: fn() -> u64,
    report_clock_ms: fn() -> u64,
    clock_valid: fn() -> bool,
    notify: fn(u8, u16, &[u8]) -> Result<bool, u32>,
    keepalive_rate: manekey::transport::ble::BleKeepaliveRate,
    #[cfg(feature = "composite-rtos-candidate")]
    notification: crate::composite_rtos_notification::Notification,
    #[cfg(feature = "composite-rtos-candidate")]
    notification_generation: u32,
}
#[cfg(feature = "composite-msc-candidate")]
pub type Direct<'a, 'b, F, E, C, B, I, R = manekey::crypto_service::rsa::NoRsa> =
    BackendOwner<'a, 'b, B, crate::composite_existing::Existing<F, E, C, R>, I>;

#[cfg(feature = "composite-msc-candidate")]
impl<'a, 'b, B, A, I, const N: usize> BackendOwner<'a, 'b, B, A, I, N>
where
    B: manekey::ctaphid::trusted::TrustedBackend,
    A: manekey::frontend::apdu::ExternalApduBackend,
    I: crate::composite_uart_pump::Io
        + crate::composite_drain::DrainIo<Error = <I as crate::composite_uart_pump::Io>::Error>,
{
    pub fn new(
        runtime: crate::composite_direct::BackendRuntime<'a, 'b, B, A, I, N>,
        clock: fn() -> u64,
        report_clock_ms: fn() -> u64,
        clock_valid: fn() -> bool,
        notify: fn(u8, u16, &[u8]) -> Result<bool, u32>,
    ) -> Self {
        Self {
            runtime,
            clock,
            report_clock_ms,
            clock_valid,
            notify,
            keepalive_rate: Default::default(),
            #[cfg(feature = "composite-rtos-candidate")]
            notification: crate::composite_rtos_notification::Notification::new(),
            #[cfg(feature = "composite-rtos-candidate")]
            notification_generation: 0,
        }
    }



    #[cfg(feature = "composite-rtos-candidate")]
    fn sync_notification_generation(&mut self) -> Result<(), u32> {
        let generation = self.runtime.ble_generation();
        if generation != self.notification_generation {
            self.notification.reset(generation).map_err(|_| REJECT)?;
            self.notification_generation = generation;
            self.keepalive_rate.reset();
        }
        Ok(())
    }

    #[cfg(feature = "composite-rtos-candidate")]
    pub fn rtos_event(&mut self, event: NormalizedEvent, payload: &[u8], handles: Handles)
        -> Result<crate::ble_link::Delivery, u32> {
        let result = self.runtime.ble_event(event, payload, handles);
        self.sync_notification_generation()?;
        if result == crate::ble_link::Delivery::WriteAccepted
            && payload == [manekey::transport::ble::command::CANCEL, 0, 0] {
            self.notification.cancel_pending().map_err(|_| REJECT)?;
        }
        if result == crate::ble_link::Delivery::WriteAccepted
            && payload.first().is_some_and(|byte| byte & 0x80 != 0) {
            self.keepalive_rate.reset();
        }
        Ok(result)
    }

    #[cfg(feature = "composite-rtos-candidate")]
    pub fn rtos_stage(&mut self, connection: u8, characteristic: u16) -> Result<bool, u32> {
        use crate::composite_rtos_notification::Error;
        if !(self.clock_valid)() { return Err(REJECT); }
        self.sync_notification_generation()?;
        let now = (self.report_clock_ms)();
        let generation = self.notification_generation;
        let queue = &mut self.notification;
        let rate = &mut self.keepalive_rate;
        self.runtime.ble_turn(|bytes| {
            rate.forward(now, bytes, |fragment| match queue.push(generation, connection, characteristic, fragment) {
                Ok(()) => Ok(true),
                Err(Error::Full) => Ok(false),
                Err(_) => Err(REJECT),
            })
        }).map_err(|_| REJECT)
    }

    #[cfg(feature = "composite-rtos-candidate")]
    pub fn rtos_claim(&mut self) -> Result<Option<crate::composite_rtos_notification::Packet>, u32> {
        self.notification.claim().map_err(|_| REJECT)
    }

    #[cfg(feature = "composite-rtos-candidate")]
    pub fn rtos_complete(&mut self, ticket: crate::composite_rtos_notification::Ticket,
        result: crate::composite_rtos_notification::Completion) -> Result<(), u32> {
        self.notification.complete(ticket, result).map_err(|_| REJECT)
    }





    pub unsafe fn table(&mut self) -> Table {
        Table {
            context: core::ptr::from_mut(self).cast(),
            deliver: Self::deliver,
            tick: Self::tick,
            turn: Self::turn,
            #[cfg(feature = "composite-rtos-candidate")]
            claim: None,
            #[cfg(feature = "composite-rtos-candidate")]
            complete: None,
            active: AtomicBool::new(false),
            poisoned: AtomicBool::new(false),
        }
    }


    #[cfg(feature = "composite-rtos-candidate")]
    pub unsafe fn rtos_table(&mut self) -> Table {
        Table {
            context: core::ptr::from_mut(self).cast(),
            deliver: Self::deliver_rtos,
            tick: Self::tick_rtos,
            turn: Self::turn,
            claim: Some(Self::claim_rtos),
            complete: Some(Self::complete_rtos),
            active: AtomicBool::new(false),
            poisoned: AtomicBool::new(false),
        }
    }

    #[cfg(feature = "composite-rtos-candidate")]
    unsafe extern "C" fn deliver_rtos(context: *mut c_void, event: *const NormalizedEvent,
        payload: *const u8, length: usize, handles: *const Handles) -> u32 {
        let owner = unsafe { &mut *context.cast::<Self>() };
        let payload = unsafe { core::slice::from_raw_parts(payload, length) };
        match owner.rtos_event(unsafe { *event }, payload, unsafe { *handles }) {
            Ok(crate::ble_link::Delivery::WriteAccepted) => 1,
            Ok(_) => 0,
            Err(_) => REJECT,
        }
    }

    #[cfg(feature = "composite-rtos-candidate")]
    unsafe extern "C" fn tick_rtos(context: *mut c_void, connection: u8, characteristic: u16) -> u32 {
        let owner = unsafe { &mut *context.cast::<Self>() };
        if owner.rtos_stage(connection, characteristic).is_ok() { 0 } else { REJECT }
    }

    #[cfg(feature = "composite-rtos-candidate")]
    unsafe extern "C" fn claim_rtos(context: *mut c_void,
        output: *mut crate::composite_rtos_notification::Packet) -> u32 {
        let owner = unsafe { &mut *context.cast::<Self>() };
        match owner.rtos_claim() {
            Ok(Some(packet)) => { unsafe { output.write(packet) }; 1 },
            Ok(None) => 0,
            Err(_) => REJECT,
        }
    }

    #[cfg(feature = "composite-rtos-candidate")]
    unsafe extern "C" fn complete_rtos(context: *mut c_void,
        ticket: *const crate::composite_rtos_notification::Ticket, result: u32) -> u32 {
        use crate::composite_rtos_notification::Completion;
        let result = match result { 0 => Completion::Accepted, 1 => Completion::Backpressure,
            _ => Completion::Unknown };
        let owner = unsafe { &mut *context.cast::<Self>() };
        if owner.rtos_complete(unsafe { *ticket }, result).is_ok() { 0 } else { REJECT }
    }
    unsafe extern "C" fn deliver(
        context: *mut c_void,
        event: *const NormalizedEvent,
        payload: *const u8,
        length: usize,
        handles: *const Handles,
    ) -> u32 {
        let owner = unsafe { &mut *context.cast::<Self>() };
        let event = unsafe { *event };
        let handles = unsafe { *handles };
        let payload = unsafe { core::slice::from_raw_parts(payload, length) };
        let delivery = owner.runtime.ble_event(event, payload, handles);
        if matches!(delivery, crate::ble_link::Delivery::StateChanged)
            || (delivery == crate::ble_link::Delivery::WriteAccepted
                && payload.first().is_some_and(|byte| byte & 0x80 != 0))
        {
            owner.keepalive_rate.reset();
        }
        u32::from(delivery == crate::ble_link::Delivery::WriteAccepted)
    }
    unsafe extern "C" fn tick(context: *mut c_void, connection: u8, characteristic: u16) -> u32 {
        let owner = unsafe { &mut *context.cast::<Self>() };
        if !(owner.clock_valid)() {
            return REJECT;
        }
        let notify = owner.notify;
        let now = (owner.report_clock_ms)();
        let rate = &mut owner.keepalive_rate;
        match owner.runtime.ble_turn(|bytes| {
            if connection == u8::MAX || characteristic == 0 {
                return Err(REJECT);
            }
            rate.forward(now, bytes, |fragment| {
                notify(connection, characteristic, fragment)
            })
        }) {
            Ok(_) => 0,
            Err(_) => REJECT,
        }
    }
    unsafe extern "C" fn turn(context: *mut c_void, now: u64) -> u32 {
        let owner = unsafe { &mut *context.cast::<Self>() };
        if !(owner.clock_valid)() {
            return REJECT;
        }
        match owner.runtime.uart_turn(now, owner.clock) {
            Ok(_) => 0,
            Err(_) => REJECT,
        }
    }
}
impl Table {





    pub unsafe fn new(
        context: *mut c_void,
        deliver: Deliver,
        tick: Tick,
        turn: Turn,
    ) -> Option<Self> {
        if context.is_null() {
            return None;
        }
        Some(Self {
            context,
            deliver,
            tick,
            turn,
            #[cfg(feature = "composite-rtos-candidate")]
            claim: None,
            #[cfg(feature = "composite-rtos-candidate")]
            complete: None,
            active: AtomicBool::new(false),
            poisoned: AtomicBool::new(false),
        })
    }
    fn enter(&self) -> bool {
        if self.poisoned.load(Ordering::Acquire) {
            return false;
        }
        if self
            .active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            self.poisoned.store(true, Ordering::Release);
            return false;
        }
        if self.poisoned.load(Ordering::Acquire) {
            self.active.store(false, Ordering::Release);
            return false;
        }
        true
    }
    fn leave(&self, valid: bool) -> bool {
        if !valid {
            self.poisoned.store(true, Ordering::Release);
        }
        let okay = !self.poisoned.load(Ordering::Acquire);
        self.active.store(false, Ordering::Release);
        okay
    }
}




pub unsafe fn deliver(
    table: *mut c_void,
    event: *const NormalizedEvent,
    payload: *const u8,
    length: usize,
    handles: *const Handles,
) -> u32 {
    if table.is_null() || event.is_null() || payload.is_null() || handles.is_null() || length > 255
    {
        return REJECT;
    }
    let table = unsafe { &*table.cast::<Table>() };
    if !table.enter() {
        return REJECT;
    }
    let value = unsafe { *event };
    let result = if value.reserved == [0; 2] && value.length as usize == length {
        unsafe { (table.deliver)(table.context, event, payload, length, handles) }
    } else {
        REJECT
    };
    if table.leave(result <= 1) {
        result
    } else {
        REJECT
    }
}


pub unsafe fn tick(table: *mut c_void, connection: u8, characteristic: u16) -> u32 {
    if table.is_null() {
        return REJECT;
    }
    let table = unsafe { &*table.cast::<Table>() };
    if !table.enter() {
        return REJECT;
    }
    let result = unsafe { (table.tick)(table.context, connection, characteristic) };
    if table.leave(result == 0) { 0 } else { REJECT }
}


pub unsafe fn turn(table: *mut c_void, now: u64) -> u32 {
    if table.is_null() {
        return REJECT;
    }
    let table = unsafe { &*table.cast::<Table>() };
    if !table.enter() {
        return REJECT;
    }
    let result = unsafe { (table.turn)(table.context, now) };
    if table.leave(result == 0) { 0 } else { REJECT }
}

#[cfg(feature = "composite-sdk-ffi-candidate")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_ble_deliver(
    table: *mut c_void,
    event: *const NormalizedEvent,
    payload: *const u8,
    length: usize,
    handles: *const Handles,
) -> u32 {
    unsafe { deliver(table, event, payload, length, handles) }
}
#[cfg(feature = "composite-sdk-ffi-candidate")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_ble_tick(
    table: *mut c_void,
    connection: u8,
    characteristic: u16,
) -> u32 {
    unsafe { tick(table, connection, characteristic) }
}
#[cfg(feature = "composite-sdk-ffi-candidate")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_composite_turn(table: *mut c_void, now: u64) -> u32 {
    unsafe { turn(table, now) }
}





#[cfg(feature = "composite-rtos-candidate")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_rtos_notification_claim(
    table: *mut c_void, output: *mut crate::composite_rtos_notification::Packet) -> u32 {
    if table.is_null() || output.is_null() { return REJECT; }
    let table = unsafe { &*table.cast::<Table>() };
    if !table.enter() { return REJECT; }
    let result = match table.claim {
        Some(claim) => unsafe { claim(table.context, output) },
        None => REJECT,
    };
    if table.leave(result <= 1) { result } else { REJECT }
}




#[cfg(feature = "composite-rtos-candidate")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_rtos_notification_complete(
    table: *mut c_void, ticket: *const crate::composite_rtos_notification::Ticket, result: u32) -> u32 {
    if table.is_null() || ticket.is_null() { return REJECT; }
    let table = unsafe { &*table.cast::<Table>() };
    if !table.enter() { return REJECT; }
    let status = match table.complete {
        Some(complete) => unsafe { complete(table.context, ticket, result) },
        None => REJECT,
    };
    if table.leave(status == 0) { 0 } else { REJECT }
}
