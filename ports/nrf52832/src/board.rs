
pub fn initialize() -> nrf52832_pac::Peripherals {
    let p = nrf52832_pac::Peripherals::take().unwrap();
    p.CLOCK.events_hfclkstarted.reset();
    p.CLOCK.tasks_hfclkstart.write(|w| unsafe { w.bits(1) });
    while p.CLOCK.events_hfclkstarted.read().bits() == 0 {}
    p.UARTE0.enable.reset();
    p.P0.outset.write(|w| unsafe { w.bits(1 << 6) });
    p.P0.dirset.write(|w| unsafe { w.bits(1 << 6) });
    p.P0.pin_cnf[6].write(|w| unsafe { w.bits(1) });
    p.P0.pin_cnf[8].write(|w| unsafe { w.bits(12) });
    p.UART0.pseltxd.write(|w| unsafe { w.bits(6) });
    p.UART0.pselrxd.write(|w| unsafe { w.bits(8) });
    p.UART0.baudrate.write(|w| unsafe { w.bits(0x01d7_e000) });
    p.UART0.config.reset();
    p.UART0.enable.write(|w| unsafe { w.bits(4) });
    p.UART0.tasks_starttx.write(|w| unsafe { w.bits(1) });
    p.UART0.events_rxdrdy.reset();
    p.UART0.tasks_startrx.write(|w| unsafe { w.bits(1) });
    p
}

pub fn send(uart: &nrf52832_pac::UART0, byte: u8) {
    uart.events_txdrdy.reset();
    uart.txd.write(|w| unsafe { w.bits(byte as u32) });
    while uart.events_txdrdy.read().bits() == 0 {}
}

pub fn write(uart: &nrf52832_pac::UART0, bytes: &[u8]) {
    for &byte in bytes {
        send(uart, byte);
    }
}

pub fn read(uart: &nrf52832_pac::UART0) -> Option<u8> {
    if uart.events_rxdrdy.read().bits() == 0 {
        return None;
    }
    uart.events_rxdrdy.reset();
    Some(uart.rxd.read().bits() as u8)
}
