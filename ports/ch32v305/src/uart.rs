
#[cfg(not(feature = "usb-3ap-es256"))]
use crate::rx_queue::{Error, RxQueue};
use ch32_hal::{self as hal, Peri, peripherals, usart};
#[cfg(not(feature = "usb-3ap-es256"))]
use core::cell::{RefCell, UnsafeCell};
#[cfg(not(feature = "usb-3ap-es256"))]
use critical_section::Mutex;

#[cfg(not(feature = "usb-3ap-es256"))]
static RX: Mutex<RefCell<RxQueue<512>>> = Mutex::new(RefCell::new(RxQueue::new()));

#[cfg(not(feature = "usb-3ap-es256"))]
struct FlashRx {
    active: bool,
    len: usize,
    fault: bool,
    bytes: [u8; 512],
}
#[cfg(not(feature = "usb-3ap-es256"))]
struct FlashRxCell(UnsafeCell<FlashRx>);

#[cfg(not(feature = "usb-3ap-es256"))]
unsafe impl Sync for FlashRxCell {}
#[cfg(not(feature = "usb-3ap-es256"))]
static FLASH_RX: FlashRxCell = FlashRxCell(UnsafeCell::new(FlashRx {
    active: false,
    len: 0,
    fault: false,
    bytes: [0; 512],
}));


#[cfg(not(feature = "usb-3ap-es256"))]
#[unsafe(link_section = ".data.flash")]
#[inline(never)]
pub(crate) fn poll_flash_rx() {
    unsafe {
        let state = FLASH_RX.0.get();
        if !core::ptr::read_volatile(core::ptr::addr_of!((*state).active)) {
            return;
        }
        let status = core::ptr::read_volatile(0x4000_4800 as *const u32);
        if status & 0x2f == 0 {
            return;
        }
        let byte = core::ptr::read_volatile(0x4000_4804 as *const u32) as u8;
        let len = core::ptr::read_volatile(core::ptr::addr_of!((*state).len));
        if status & 0xf != 0 || len >= 512 {
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*state).fault), true);
        } else {
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!((*state).bytes)
                    .cast::<u8>()
                    .add(len),
                byte,
            );
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*state).len), len + 1);
        }
    }
}

#[cfg(not(feature = "usb-3ap-es256"))]
pub(crate) fn finish_flash_rx(cs: critical_section::CriticalSection<'_>) {
    let state = unsafe { &mut *FLASH_RX.0.get() };
    let mut queue = RX.borrow(cs).borrow_mut();
    if state.fault {
        queue.fail(Error::Hardware);
    } else {
        for byte in &state.bytes[..state.len] {
            queue.push(*byte);
        }
    }
    state.bytes[..state.len].fill(0);
    state.len = 0;
    state.fault = false;
}

#[cfg(not(feature = "usb-3ap-es256"))]
#[qingke_rt::interrupt]
fn USART3() {
    let status = hal::pac::USART3.statr().read();
    if status.rxne() || status.ore() || status.fe() || status.ne() || status.pe() {
        let byte = hal::pac::USART3.datar().read().dr() as u8;
        critical_section::with(|cs| {
            let mut queue = RX.borrow(cs).borrow_mut();
            if status.ore() || status.fe() || status.ne() || status.pe() {
                queue.fail(Error::Hardware);
            } else {
                queue.push(byte);
            }
        });
    }
}

#[cfg(not(feature = "usb-3ap-es256"))]
pub struct BufferedUart {
    uart: usart::Uart<'static, peripherals::USART3, hal::mode::Blocking>,
}
#[cfg(not(feature = "usb-3ap-es256"))]
impl BufferedUart {
    pub fn new(
        peripheral: Peri<'static, peripherals::USART3>,
        rx: Peri<'static, peripherals::PB11>,
        tx: Peri<'static, peripherals::PB10>,
    ) -> Result<Self, usart::ConfigError> {
        let mut config = usart::Config::default();
        config.baudrate = 115200;
        let uart = usart::Uart::new_blocking(peripheral, rx, tx, config)?;
        hal::pac::USART3.ctlr1().modify(|w| w.set_rxneie(true));
        critical_section::with(|_| unsafe {
            (*FLASH_RX.0.get()).active = true;
        });
        Ok(Self { uart })
    }
    pub fn receive(&mut self) -> Result<Option<u8>, Error> {
        critical_section::with(|cs| RX.borrow(cs).borrow_mut().pop())
    }
    pub fn write(&mut self, bytes: &[u8]) -> Result<(), usart::Error> {
        self.uart.blocking_write(bytes)?;
        self.uart.blocking_flush()
    }
}

#[cfg(any(feature = "usb-3ap-es256", any()                ))]
pub struct BootLog(usart::UartTx<'static, peripherals::USART3, hal::mode::Blocking>);

#[cfg(any(feature = "usb-3ap-es256", any()                ))]
impl BootLog {
    pub fn new(
        peripheral: Peri<'static, peripherals::USART3>,
        tx: Peri<'static, peripherals::PB10>,
    ) -> Result<Self, usart::ConfigError> {
        let mut config = usart::Config::default();
        config.baudrate = 115200;
        usart::UartTx::new_blocking(peripheral, tx, config).map(Self)
    }

    pub fn write(&mut self, bytes: &[u8]) -> Result<(), usart::Error> {
        self.0.blocking_write(bytes)?;
        self.0.blocking_flush()
    }
}
