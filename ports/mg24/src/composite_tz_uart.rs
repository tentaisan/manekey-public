
use crate::composite_uart_pump::Io;
#[cfg(feature = "composite-tz-owner-offline")]
use crate::composite_drain::{Drain, DrainIo};

pub const EMPTY: u32 = 0x100;
pub const FAULT: u32 = 0x101;
pub const BUSY: u32 = 0x102;


#[cfg(feature = "composite-tz-owner-offline")]
pub struct SecureUart<I, C> {
    io: I,
    fault: bool,
    clock_valid: fn() -> bool,
    now: C,
    drain: Option<Drain>,
}

#[cfg(feature = "composite-tz-owner-offline")]
impl<I, C> SecureUart<I, C>
where
    I: Io + DrainIo<Error = <I as Io>::Error>,
    C: FnMut() -> Option<u64>,
{
    pub const fn new(io: I, clock_valid: fn() -> bool, now: C) -> Self {
        Self { io, fault: false, clock_valid, now, drain: None }
    }







    #[cfg(feature = "composite-tz-owner-offline")]
    pub unsafe fn binding(self: core::pin::Pin<&mut Self>) -> crate::composite_tz_owner::SecureUartBinding {
        crate::composite_tz_owner::SecureUartBinding {
            context: unsafe { self.get_unchecked_mut() } as *mut Self as *mut core::ffi::c_void,
            operation: Self::callback,
        }
    }

    fn operation(&mut self, command: u32) -> u32 {
        if self.fault { return FAULT; }
        if !(self.clock_valid)() { self.fault = true; return FAULT; }
        let operation = command >> 8;
        if operation > 6 || (operation != 3 && command & 0xff != 0) { return FAULT; }
        if operation == 5 {
            if self.drain.is_some() { return FAULT; }
            let Some(now) = (self.now)() else { self.fault = true; return FAULT; };
            self.drain = Drain::new(now, 5).ok();
            return if self.drain.is_some() { 0 } else { self.fault = true; FAULT };
        }
        if operation == 6 {
            let Some(drain) = self.drain.as_mut() else { return FAULT; };
            let Some(now) = (self.now)() else { self.fault = true; return FAULT; };
            return match drain.step(now, &mut self.io) {
                Ok(false) => 0,
                Ok(true) => { self.drain = None; 1 },
                Err(_) => { self.fault = true; FAULT },
            };
        }
        if self.drain.is_some() { return FAULT; }
        let result = match operation {
            0 => Ok(u32::from(self.io.needs_service())),
            1 => self.io.check_fault().map(|()| 0),
            2 => self.io.read().map(|value| value.map_or(EMPTY, u32::from)),
            3 => self.io.write(command as u8).map(u32::from),
            4 => self.io.tx_idle().map(u32::from),
            _ => unreachable!(),
        };
        match result {
            Ok(value) => value,
            Err(_) => { self.fault = true; FAULT }
        }
    }




    pub unsafe extern "C" fn callback(context: *mut core::ffi::c_void, command: u32) -> u32 {
        let Some(adapter) = (unsafe { context.cast::<Self>().as_mut() }) else { return FAULT; };
        adapter.operation(command)
    }
}

#[cfg(all(feature = "composite-tz-frontend-offline", target_arch = "arm", target_os = "none"))]
pub mod nonsecure {
    use super::{BUSY, EMPTY, FAULT, Io};
    unsafe extern "C" { fn manekey_mg24_tz_uart(command: u32) -> u32; }

    #[derive(Debug)]
    pub enum Error { Busy, Fault }

    pub struct Uart { _private: () }
    impl Uart {


        pub unsafe fn new() -> Self { Self { _private: () } }
        fn call(command: u32) -> Result<u32, Error> {
            match unsafe { manekey_mg24_tz_uart(command) } {
                BUSY => Err(Error::Busy),
                FAULT => Err(Error::Fault),
                value => Ok(value),
            }
        }
        fn boolean(command: u32) -> Result<bool, Error> {
            match Self::call(command)? { 0 => Ok(false), 1 => Ok(true), _ => Err(Error::Fault) }
        }
        pub fn begin_drain(&mut self) -> Result<(), Error> {
            match Self::call(5 << 8)? { 0 => Ok(()), _ => Err(Error::Fault) }
        }
        pub fn drain_step(&mut self) -> Result<bool, Error> { Self::boolean(6 << 8) }
    }
    impl Io for Uart {
        type Error = Error;
        fn needs_service(&mut self) -> bool { Self::boolean(0).unwrap_or(true) }
        fn check_fault(&mut self) -> Result<(), Error> {
            match Self::call(1 << 8)? { 0 => Ok(()), _ => Err(Error::Fault) }
        }
        fn read(&mut self) -> Result<Option<u8>, Error> {
            match Self::call(2 << 8)? { EMPTY => Ok(None), n if n <= 255 => Ok(Some(n as u8)), _ => Err(Error::Fault) }
        }
        fn write(&mut self, value: u8) -> Result<bool, Error> { Self::boolean((3 << 8) | u32::from(value)) }
        fn tx_idle(&mut self) -> Result<bool, Error> { Self::boolean(4 << 8) }
    }
}
