
use crate::usb_layout::{PacketMemory, dma_offset, valid_dma_region};
use core::{
    cell::RefCell,
    ptr,
    sync::atomic::{Ordering, compiler_fence},
};
use critical_section::Mutex;
use usb_device::{
    Result, UsbDirection, UsbError,
    bus::{PollResult, UsbBus},
    endpoint::{EndpointAddress, EndpointType},
};

const BASE: usize = 0x4002_3400;
const NAK: u8 = 2;
const STALL: u8 = 3;

fn read(offset: usize) -> u8 {


    unsafe {
        match offset {
            0x20 | 0x22 | 0x24 | 0x26 => ptr::read_volatile((BASE + offset) as *const u16) as u8,
            _ => ptr::read_volatile((BASE + offset) as *const u8),
        }
    }
}
fn write(offset: usize, value: u8) {
    unsafe {
        match offset {
            0x20 | 0x22 | 0x24 | 0x26 => {
                ptr::write_volatile((BASE + offset) as *mut u16, u16::from(value))
            }
            _ => ptr::write_volatile((BASE + offset) as *mut u8, value),
        }
    }
}
fn receive_length() -> usize {
    unsafe { usize::from(ptr::read_volatile((BASE + 8) as *const u16)) }
}
fn control(ep: usize) -> usize {
    0x22 + ep * 4
}
fn response(ep: usize, input: bool, value: u8) {
    let shift = if input { 0 } else { 2 };
    let offset = control(ep);
    write(offset, (read(offset) & !(3 << shift)) | (value << shift));
}

struct State {
    memory: &'static mut PacketMemory,
    allocated: [[bool; 2]; 2],
    received: [Option<usize>; 2],
    setup: bool,
    pending_in: [bool; 2],
    completed: u16,
    suspended: bool,
    failed: bool,


}

pub struct Bus {
    state: Mutex<RefCell<State>>,
    _device: ch32_hal::Peri<'static, ch32_hal::peripherals::USBFS>,
    _dm: ch32_hal::gpio::Input<'static>,
    _dp: ch32_hal::gpio::Input<'static>,
}

impl Bus {
    pub fn new(
        device: ch32_hal::Peri<'static, ch32_hal::peripherals::USBFS>,
        dm: ch32_hal::Peri<'static, ch32_hal::peripherals::PC16>,
        dp: ch32_hal::Peri<'static, ch32_hal::peripherals::PC17>,
        memory: &'static mut PacketMemory,
    ) -> Option<Self> {
        if ch32_hal::rcc::clocks().hclk.0 != 48_000_000
            || !valid_dma_region(
                memory as *mut _ as usize,
                core::mem::size_of::<PacketMemory>(),
            )
        {
            return None;
        }
        #[cfg(feature = "pmp-monitor")]
        if memory as *const _ as usize + core::mem::size_of::<PacketMemory>()
            > crate::pmp::SHARED.start as usize
        {
            return None;
        }
        Some(Self {
            state: Mutex::new(RefCell::new(State {
                memory,
                allocated: [[false; 2]; 2],
                received: [None; 2],
                setup: false,
                pending_in: [false; 2],
                completed: 0,
                suspended: false,
                failed: false,


            })),
            _device: device,
            _dm: ch32_hal::gpio::Input::new(dm, ch32_hal::gpio::Pull::None),
            _dp: ch32_hal::gpio::Input::new(dp, ch32_hal::gpio::Pull::Up),
        })
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        critical_section::with(|cs| f(&mut self.state.borrow(cs).borrow_mut()))
    }







    pub fn stop(&self) -> bool {
        self.with(|state| {
            state.failed = true;
            write(2, 0);
            write(0, 0);
            write(1, 0);
            ch32_hal::pac::AFIO.ctlr().modify(|w| {
                w.set_udm_pue(0);
                w.set_udp_pue(0);
                w.set_usb_ioen(false);
            });
            compiler_fence(Ordering::SeqCst);

            read(0) == 0 && read(1) & 0x81 == 0
        })
    }

    fn initialize(state: &mut State) {
        write(3, 0);
        write(0x0c, 0xc0);
        write(0x0d, 0);
        write(0x0e, 0);
        for (ep, address) in [
            state.memory.control.as_ptr() as usize,
            state.memory.hid_out.as_ptr() as usize,
        ]
        .into_iter()
        .enumerate()
        {
            let offset = dma_offset(address, if ep == 0 { 64 } else { 128 }).unwrap();
            let register = (BASE + 0x10 + ep * 4) as *mut u32;
            unsafe {
                ptr::write_volatile(register, u32::from(offset));
                #[cfg(feature = "pmp-monitor")]
                if ptr::read_volatile(register) & 0x7fff != u32::from(offset) {
                    state.failed = true;
                    write(0, 0);
                    write(1, 0);
                    return;
                }
            }
            write(0x20 + ep * 4, 0);
            write(control(ep), NAK | (NAK << 2));
        }
        response(0, false, 0);
        if state.allocated[1][0] {
            response(1, false, 0);
        }
        state.received = [None; 2];
        state.setup = false;
        state.pending_in = [false; 2];
        state.completed = 0;
        state.suspended = false;
        state.failed = false;
    }
}

impl UsbBus for Bus {
    fn alloc_ep(
        &mut self,
        direction: UsbDirection,
        address: Option<EndpointAddress>,
        kind: EndpointType,
        size: u16,
        _: u8,
    ) -> Result<EndpointAddress> {
        let ep = address.map_or(if kind == EndpointType::Control { 0 } else { 1 }, |a| {
            a.index()
        });
        let data_endpoint = if cfg!(feature = "card-ccid") {
            EndpointType::Bulk
        } else {
            EndpointType::Interrupt
        };
        if ep > 1
            || size == 0
            || size > 64
            || (ep == 0 && kind != EndpointType::Control)
            || (ep == 1 && kind != data_endpoint)
        {
            return Err(UsbError::EndpointOverflow);
        }
        if address.is_some_and(|a| a.direction() != direction) {
            return Err(UsbError::InvalidEndpoint);
        }
        self.with(|state| {
            let slot = &mut state.allocated[ep][usize::from(direction == UsbDirection::In)];
            if *slot {
                return Err(UsbError::InvalidEndpoint);
            }
            *slot = true;
            Ok(EndpointAddress::from_parts(ep, direction))
        })
    }

    fn enable(&mut self) {
        self.with(|state| {
            ch32_hal::pac::RCC
                .apb2pcenr()
                .modify(|w| w.set_afioen(true));
            ch32_hal::pac::RCC
                .ahbpcenr()
                .modify(|w| w.set_usbfsen(true));
            write(0, 0);
            ch32_hal::pac::AFIO.ctlr().modify(|w| {
                w.set_udm_pue(0);
                w.set_udp_pue(3);
                w.set_usb_phy_v33(true);
                w.set_usb_ioen(true);
            });
            Self::initialize(state);
            #[cfg(feature = "pmp-monitor")]
            if state.failed {
                return;
            }
            compiler_fence(Ordering::SeqCst);
            write(6, 0xff);
            write(1, 0x81);

            <ch32_hal::interrupt::typelevel::USBFS as ch32_hal::interrupt::typelevel::Interrupt>::disable();
            write(2, 7);
            write(0, 0x29);
        });
    }

    fn reset(&self) {
        self.with(Self::initialize);
    }
    fn set_device_address(&self, address: u8) {
        self.with(|_| write(3, address & 0x7f));
    }

    fn write(&self, address: EndpointAddress, data: &[u8]) -> Result<usize> {
        self.with(|state| {
            let ep = address.index();
            if ep > 1 || !address.is_in() || !state.allocated[ep][1] || state.failed {
                return Err(UsbError::InvalidEndpoint);
            }
            if data.len() > 64 {
                return Err(UsbError::BufferOverflow);
            }
            if state.pending_in[ep] {
                return Err(UsbError::WouldBlock);
            }




            let destination = if ep == 0 {
                state.memory.control.as_mut_ptr()
            } else {
                state.memory.hid_in.as_mut_ptr()
            };
            for (index, byte) in data.iter().enumerate() {
                unsafe {
                    ptr::write_volatile(destination.add(index), *byte);
                }
            }
            compiler_fence(Ordering::SeqCst);
            write(0x20 + ep * 4, data.len() as u8);
            state.pending_in[ep] = true;
            response(ep, true, 0);
            Ok(data.len())
        })
    }

    fn read(&self, address: EndpointAddress, data: &mut [u8]) -> Result<usize> {
        self.with(|state| {
            let ep = address.index();
            if ep > 1 || address.is_in() || !state.allocated[ep][0] || state.failed {
                return Err(UsbError::InvalidEndpoint);
            }
            let length = state.received[ep].ok_or(UsbError::WouldBlock)?;
            if length > data.len() {
                return Err(UsbError::BufferOverflow);
            }
            let source = if ep == 0 {
                state.memory.control.as_ptr()
            } else {
                state.memory.hid_out.as_ptr()
            };
            compiler_fence(Ordering::SeqCst);
            for (index, byte) in data[..length].iter_mut().enumerate() {
                *byte = unsafe { ptr::read_volatile(source.add(index)) };
            }
            state.received[ep] = None;
            state.setup = false;
            response(ep, false, 0);
            Ok(length)
        })
    }

    fn set_stalled(&self, address: EndpointAddress, stalled: bool) {
        self.with(|state| {
            let ep = address.index();
            if ep > 1 {
                return;
            }
            let input = address.is_in();


            if !stalled && (!cfg!(feature = "card-ccid") || ep != 0) {
                let toggle = if input { 0x40 } else { 0x80 };
                write(control(ep), read(control(ep)) & !toggle);
            }
            response(
                ep,
                input,
                if stalled {
                    STALL
                } else if input || state.received[ep].is_some() {
                    NAK
                } else {
                    0
                },
            );
        });
    }
    fn is_stalled(&self, address: EndpointAddress) -> bool {
        self.with(|_| {
            address.index() <= 1
                && ((read(control(address.index())) >> if address.is_in() { 0 } else { 2 }) & 3)
                    == STALL
        })
    }
    fn suspend(&self) {}
    fn resume(&self) {}

    fn poll(&self) -> PollResult {
        self.with(|state| {




            if state.failed {
                return PollResult::None;
            }
            let flags = read(6);
            if flags & 0x10 != 0 {





                state.failed = true;
                write(0, 0);
                return PollResult::None;
            }
            if flags & 1 != 0 {




                write(6, flags);
                return PollResult::Reset;
            }
            if flags & 2 != 0 {
                let status = read(7);
                let length = receive_length();





                let ep = crate::usb_event::endpoint(status);
                let token = status & 0x30;
                if ep > 1 {




                    state.failed = true;
                    write(0, 0);
                    return PollResult::None;
                }
                match token {
                    0x30 if ep == 0 => {






                        state.received[0] = Some(8);
                        state.setup = true;
                        state.pending_in[0] = false;
                        state.completed &= !1;
                        write(control(0), 0xc0 | NAK | (NAK << 2));
                    }
                    0x00 if status & 0x40 != 0 => {




                        if length > 64 || state.received[ep].is_some() {




                            state.failed = true;
                            write(0, 0);
                            return PollResult::None;
                        }
                        state.received[ep] = Some(length);
                        write(control(ep), read(control(ep)) ^ 0x80);
                        response(ep, false, NAK);
                    }
                    0x20 if state.pending_in[ep] => {




                        state.pending_in[ep] = false;
                        state.completed |= 1 << ep;
                        write(control(ep), read(control(ep)) ^ 0x40);
                        response(ep, true, NAK);
                    }
                    _ => {}
                }
                write(6, 2);
            }
            if flags & 4 != 0 {
                write(6, 4);
                let suspended = read(5) & 4 != 0;
                if suspended != state.suspended {
                    state.suspended = suspended;
                    return if suspended {
                        PollResult::Suspend
                    } else {
                        PollResult::Resume
                    };
                }
            }
            let out = u16::from(state.received[0].is_some() && !state.setup)
                | (u16::from(state.received[1].is_some()) << 1);
            let setup = u16::from(state.setup);
            let completed = core::mem::take(&mut state.completed);
            if out | setup | completed == 0 {
                PollResult::None
            } else {
                PollResult::Data {
                    ep_out: out,
                    ep_in_complete: completed,
                    ep_setup: setup,
                }
            }
        })
    }
}
