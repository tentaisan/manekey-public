
use efr32mg24_hal::pac;
use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};



static START_STATE: AtomicU8 = AtomicU8::new(0);
static START_CLOCK: AtomicU32 = AtomicU32::new(0);

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Context,
    Clock,
    Irq,
}










pub unsafe fn initialize(pclk_hz: u32) -> Result<(), Error> {
    let exception: u32;
    unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
    if !crate::serial_config::cold_context_allowed(
        exception,
        cortex_m::register::primask::read().is_inactive(),
    ) {
        return Err(Error::Context);
    }
    let div = crate::serial_config::divider_field(pclk_hz, 115_200).ok_or(Error::Clock)?;
    let ppusatd0 = unsafe { core::ptr::read_volatile(0x4400_8060 as *const u32) };
    let (cmu_base, gpio_base) = crate::serial_config::uart_control_aliases(ppusatd0)
        .ok_or(Error::Context)?;
    let cmu = unsafe { &*(cmu_base as *const pac::cmu_s::RegisterBlock) };
    let gpio = unsafe { &*(gpio_base as *const pac::gpio_s::RegisterBlock) };
    let uart = unsafe { &*pac::Usart0S::ptr() };
    unsafe {
        cmu.clken0()
            .modify(|_, w| w.gpio().set_bit().usart0().set_bit());
        cortex_m::asm::dsb();
        if !cmu.clken0().read().gpio().bit_is_set()
            || !cmu.clken0().read().usart0().bit_is_set()
            || core::ptr::read_volatile(0x4400_8060 as *const u32) != ppusatd0 {
            return Err(Error::Clock);
        }
        gpio.portc_dout().modify(|r, w| w.bits(r.bits() | (1 << 6)));
        gpio.portc_model()
            .modify(|r, w| w.bits((r.bits() & !(0xff << 24)) | (0x14 << 24)));
        gpio.usart0_txroute()
            .write(|w| w.port().bits(2).pin().bits(6));
        gpio.usart0_rxroute()
            .write(|w| w.port().bits(2).pin().bits(7));
        gpio.usart0_routeen()
            .write(|w| w.txpen().set_bit().rxpen().set_bit());
        cortex_m::asm::dsb();
        if !crate::serial_config::uart_gpio_ready(
            gpio.portc_model().read().bits(), gpio.portc_dout().read().bits(),
            gpio.usart0_txroute().read().bits(), gpio.usart0_rxroute().read().bits(),
            gpio.usart0_routeen().read().bits(),
        ) || core::ptr::read_volatile(0x4400_8060 as *const u32) != ppusatd0 {
            return Err(Error::Irq);
        }
        uart.en().write(|w| w.en().set_bit());
        uart.ctrl().write(|w| w.bits(0));
        uart.frame()
            .write(|w| w.databits().bits(5).parity().none().stopbits().one());
        uart.clkdiv().write(|w| w.div().bits(div));
        uart.cmd().write(|w| w.txen().set_bit().rxen().set_bit());
    }
    Ok(())
}









pub unsafe fn initialize_from_sdk() -> Result<u32, Error> {
    unsafe extern "C" {
        fn manekey_mg24_ble_usart_clock_hz() -> u32;
    }
    let hz = unsafe { manekey_mg24_ble_usart_clock_hz() };
    unsafe {
        initialize(hz)?;
    }
    Ok(hz)
}



pub fn sdk_clock_matches(expected: u32) -> bool {
    unsafe extern "C" {
        fn manekey_mg24_ble_usart_clock_hz() -> u32;
    }
    expected != 0 && unsafe { manekey_mg24_ble_usart_clock_hz() } == expected
}










#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_composite_start() -> u32 {
    let exception: u32;
    unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
    if !crate::serial_config::uart_start_context_allowed(
        exception, cortex_m::register::primask::read().is_inactive(),
        cfg!(any(feature = "composite-rtos-entry-offline", feature = "composite-tz-entry-offline")),
    )
        || START_STATE.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_err()
    {
        return 0x21;
    }
    let result = cortex_m::interrupt::free(|_| unsafe {
        let hz = initialize_from_sdk()?;
        let mut core = cortex_m::Peripherals::steal();
        enable_rx_irq(&mut core.NVIC)?;
        Ok::<u32, Error>(hz)
    });
    match result {
        Ok(hz) => {
            START_CLOCK.store(hz, Ordering::Release);
            START_STATE.store(2, Ordering::Release);
            0
        }
        Err(_) => {
            START_STATE.store(3, Ordering::Release);
            0x21
        }
    }
}


pub fn started_clock_matches() -> bool {
    START_STATE.load(Ordering::Acquire) == 2
        && sdk_clock_matches(START_CLOCK.load(Ordering::Acquire))
}










pub unsafe fn enable_rx_irq(nvic: &mut cortex_m::peripheral::NVIC) -> Result<(), Error> {
    unsafe extern "C" {
        fn manekey_mg24_ble_vectors_ready() -> i32;
    }
    let exception: u32;
    unsafe { core::arch::asm!("mrs {}, IPSR", out(reg) exception, options(nomem, nostack)) };
    let uart = unsafe { &*pac::Usart0S::ptr() };
    let irq = pac::Interrupt::USART0_RX;
    let vector_ready = unsafe { manekey_mg24_ble_vectors_ready() } == 1;
    let vtor = unsafe { core::ptr::read_volatile(0xe000_ed08 as *const u32) };
    let vector = if vector_ready && vtor & 0x1ff == 0 {
        unsafe { core::ptr::read_volatile((vtor as usize + (16 + 9) * 4) as *const u32) }
    } else {
        0
    };
    let correct_handler = vector
        == (crate::composite_rx::manekey_mg24_composite_uart_rx_irq as *const () as usize as u32
            | 1);
    let rx_active = uart.status().read().rxdatav().bit_is_set()
        || uart.if_().read().rxof().bit_is_set()
        || uart.ien().read().bits() != 0
        || crate::composite_rx::needs_service();
    if !crate::serial_config::uart_irq_start_allowed(
        vector_ready && correct_handler,
        cortex_m::register::primask::read().is_inactive(),
        exception,
        cortex_m::peripheral::NVIC::is_enabled(irq),
        cortex_m::peripheral::NVIC::is_pending(irq),
        rx_active,
    ) {
        return Err(Error::Irq);
    }
    unsafe { nvic.set_priority(irq, crate::serial_config::UART_IRQ_PRIORITY) };
    if cortex_m::peripheral::NVIC::get_priority(irq) != crate::serial_config::UART_IRQ_PRIORITY {
        return Err(Error::Irq);
    }
    uart.ien().write(|w| w.rxdatav().set_bit().rxof().set_bit());
    cortex_m::asm::dsb();
    if uart.ien().read().bits() != ((1 << 2) | (1 << 4)) {
        return Err(Error::Irq);
    }
    unsafe { cortex_m::peripheral::NVIC::unmask(irq) };
    cortex_m::asm::dsb();
    cortex_m::asm::isb();
    if !cortex_m::peripheral::NVIC::is_enabled(irq) {
        return Err(Error::Irq);
    }
    Ok(())
}
