
use manekey_platform_support::uart_rx::{Error, RxQueue};

pub trait Input {
    fn overflow(&mut self) -> bool;
    fn clear_overflow(&mut self);
    fn read(&mut self) -> Option<u8>;
}
pub struct Receiver<const N: usize> {
    queue: RxQueue<N>,
}
impl<const N: usize> Receiver<N> {
    pub const fn new() -> Self {
        Self {
            queue: RxQueue::new(),
        }
    }
    #[inline(always)]
    pub fn service(&mut self, input: &mut impl Input) -> u32 {
        let mut received = 0;
        if input.overflow() {
            self.queue.fail(Error::Hardware);
            input.clear_overflow();
        }
        for _ in 0..64 {
            match input.read() {
                Some(byte) => { self.queue.push(byte); received += 1; },
                None => break,
            }
        }
        received
    }
    pub fn pop(&mut self) -> Result<Option<u8>, Error> {
        self.queue.pop()
    }
    pub fn fault(&self) -> Option<Error> {
        self.queue.fault()
    }
    pub fn needs_service(&self) -> bool {
        self.queue.needs_service()
    }


    pub fn reset_after_drain(&mut self) {
        self.queue = RxQueue::new();
    }
}

#[cfg(target_arch = "arm")]
mod hardware {
    use super::*;
    use core::cell::UnsafeCell;
    use cortex_m::interrupt;
    use efr32mg24_hal::pac;













    struct Shared(UnsafeCell<Receiver<2048>>);


    unsafe impl Sync for Shared {}
    static RECEIVER: Shared = Shared(UnsafeCell::new(Receiver::new()));
    struct Usart;
    impl Input for Usart {
        #[inline(always)]
        fn overflow(&mut self) -> bool {
            unsafe { &*pac::Usart0S::ptr() }
                .if_()
                .read()
                .rxof()
                .bit_is_set()
        }
        #[inline(always)]
        fn clear_overflow(&mut self) {


            let usart = unsafe { &*pac::Usart0S::ptr() };
            unsafe {
                core::ptr::write_volatile(
                    (usart.if_().as_ptr() as usize + 0x2000) as *mut u32,
                    1 << 4,
                )
            };
        }
        #[inline(always)]
        fn read(&mut self) -> Option<u8> {
            let usart = unsafe { &*pac::Usart0S::ptr() };
            if usart.status().read().rxdatav().bit_is_set() {
                Some(usart.rxdata().read().rxdata().bits())
            } else {
                None
            }
        }
    }


    #[unsafe(no_mangle)]
    #[cfg_attr(feature = "composite-tz-owner-offline", unsafe(link_section = ".text.mg24_uart_irq"))]
    #[cfg_attr(not(feature = "composite-tz-owner-offline"), unsafe(link_section = ".ram_text"))]
    #[inline(never)]
    pub extern "C" fn manekey_mg24_composite_uart_rx_irq() {
        let received = interrupt::free(|_| unsafe { &mut *RECEIVER.0.get() }.service(&mut Usart));



        let _ = received;
    }
    pub fn pop() -> Result<Option<u8>, Error> {
        interrupt::free(|_| unsafe { &mut *RECEIVER.0.get() }.pop())
    }
    pub fn fault() -> Option<Error> {
        interrupt::free(|_| unsafe { &*RECEIVER.0.get() }.fault())
    }
    pub fn needs_service() -> bool {
        interrupt::free(|_| unsafe { &*RECEIVER.0.get() }.needs_service())
    }


    pub unsafe fn discard_batch() -> bool {
        interrupt::free(|_| {
            let receiver = unsafe { &mut *RECEIVER.0.get() };
            let mut active = false;


            for _ in 0..64 {
                match receiver.pop() {
                    Ok(Some(_)) => {
                        active = true;


                    }
                    Ok(None) => break,
                    Err(_) => {
                        active = true;
                        receiver.reset_after_drain();
                        break;
                    }
                }
            }
            let mut usart = Usart;
            if usart.overflow() {
                active = true;
                usart.clear_overflow();
            }
            for _ in 0..64 {
                if usart.read().is_none() { break; }
                active = true;


            }


            active || receiver.needs_service()
        })
    }


    pub unsafe fn finish_if_idle() -> bool {
        interrupt::free(|_| {
            let receiver = unsafe { &mut *RECEIVER.0.get() };
            let usart = unsafe { &*pac::Usart0S::ptr() };
            if receiver.needs_service()
                || usart.status().read().rxdatav().bit_is_set()
                || usart.if_().read().rxof().bit_is_set()
                || cortex_m::peripheral::NVIC::is_pending(pac::Interrupt::USART0_RX)
            {
                return false;
            }
            receiver.reset_after_drain();
            !usart.status().read().rxdatav().bit_is_set()
                && !usart.if_().read().rxof().bit_is_set()
                && !cortex_m::peripheral::NVIC::is_pending(pac::Interrupt::USART0_RX)
        })
    }

    pub unsafe fn reset_after_drain() {
        interrupt::free(|_| unsafe { &mut *RECEIVER.0.get() }.reset_after_drain());
    }
}
#[cfg(target_arch = "arm")]
pub use hardware::{discard_batch, fault, finish_if_idle, manekey_mg24_composite_uart_rx_irq, needs_service, pop, reset_after_drain};
