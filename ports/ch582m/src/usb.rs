

use crate::boot::{SYS, read8, read16, write8, write16};
use core::{
    cell::{RefCell, UnsafeCell},
    ptr,
    sync::atomic::{Ordering, compiler_fence},
};
use critical_section::Mutex;
use usb_device::{
    Result, UsbDirection, UsbError,
    bus::{PollResult, UsbBus},
    endpoint::{EndpointAddress, EndpointType},
};

#[cfg(any(feature = "task", feature = "pmp"))]
#[unsafe(no_mangle)]
static CH582_USB_LAST_FAULT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

pub(super) const BASE: usize = 0x4000_8000;
const RAM: usize = 0x2000_0000;
const RAM_END: usize = RAM + 32 * 1024;
const ENDPOINTS: usize = 3;

#[repr(C, align(4))]
pub struct PacketMemory {
    bytes: UnsafeCell<[u8; 64 + (ENDPOINTS - 1) * 128]>,
}
impl PacketMemory {
    pub const fn new() -> Self {
        Self {
            bytes: UnsafeCell::new([0; 64 + (ENDPOINTS - 1) * 128]),
        }
    }

    fn packet(&self, ep: usize, input: bool) -> *mut u8 {
        let offset = if ep == 0 {
            0
        } else {
            64 + (ep - 1) * 128 + usize::from(input) * 64
        };
        self.bytes.get().cast::<u8>().wrapping_add(offset)
    }
}
const NAK: u8 = 2;
const STALL: u8 = 3;

fn read(offset: usize) -> u8 {
    read8(BASE + offset)
}
fn write(offset: usize, value: u8) {
    write8(BASE + offset, value);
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
    allocated: [[bool; 2]; ENDPOINTS],
    received: [Option<usize>; ENDPOINTS],
    setup: bool,
    pending_in: [bool; ENDPOINTS],
    completed: u16,
    suspended: bool,
    failed: bool,
    #[cfg(any(feature = "task", feature = "pmp"))]
    detached_at: u32,
}

pub struct Bus {
    state: Mutex<RefCell<State>>,
}
impl Bus {
    pub fn new(memory: &'static mut PacketMemory) -> Option<Self> {
        let address = memory as *mut _ as usize;
        if address % 4 != 0
            || address < RAM
            || address + core::mem::size_of::<PacketMemory>() > RAM_END
        {
            return None;
        }
        Some(Self {
            state: Mutex::new(RefCell::new(State {
                memory,
                allocated: [[false; 2]; ENDPOINTS],
                received: [None; ENDPOINTS],
                setup: false,
                pending_in: [false; ENDPOINTS],
                completed: 0,
                suspended: false,
                failed: false,
                #[cfg(any(feature = "task", feature = "pmp"))]
                detached_at: 0,
            })),
        })
    }

    #[cfg(feature = "pmp")]
    pub fn dma_is_private(private_end: usize) -> bool {
        let base = RAM + usize::from(read16(BASE + 0x10));
        if base & 3 != 0 || base + core::mem::size_of::<PacketMemory>() > private_end {
            return false;
        }
        (1..ENDPOINTS)
            .all(|ep| RAM + usize::from(read16(BASE + 0x10 + ep * 4)) == base + 64 + (ep - 1) * 128)
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        critical_section::with(|cs| f(&mut self.state.borrow(cs).borrow_mut()))
    }

    #[cfg(any(feature = "task", feature = "pmp"))]
    pub(super) fn attach(&self) {
        self.with(|_| Self::enable_port());
    }

    fn enable_port() {
        write(6, 0x1f);
        write(1, 0x81);
        write(2, 7);
        write(0, 0x29);
        write16(SYS + 0x1a, (read16(SYS + 0x1a) & !0x40) | 0x80);
    }

    fn stop_port() {
        write(2, 0);
        write(1, 0);
        write(0, 0x06);
        write16(SYS + 0x1a, read16(SYS + 0x1a) & !0xc0);
    }

    fn fault(state: &mut State, reason: u8, flags: u8) -> PollResult {
        state.failed = true;
        #[cfg(any(feature = "task", feature = "pmp"))]
        {
            CH582_USB_LAST_FAULT.store(
                u32::from_le_bytes([flags, read(7), read(8), reason]),
                Ordering::Relaxed,
            );
            Self::stop_port();
            state.detached_at = crate::boot::milliseconds() as u32;

            PollResult::Reset
        }
        #[cfg(not(any(feature = "task", feature = "pmp")))]
        {
            let _ = (reason, flags);
            write(0, 0);
            PollResult::None
        }
    }

    fn initialize(state: &mut State) {
        write(3, 0);
        write(0x0c, 0xc0);
        write(0x0d, 0x0c);
        write(0x0e, 0);
        for ep in 0..ENDPOINTS {
            let address = state.memory.packet(ep, false) as usize;
            write16(BASE + 0x10 + ep * 4, (address - RAM) as u16);
            write(0x20 + ep * 4, 0);
            write(control(ep), NAK | (NAK << 2));
        }
        response(0, false, 0);
        for ep in 1..ENDPOINTS {
            if state.allocated[ep][0] {
                response(ep, false, 0);
            }
        }
        state.received = [None; ENDPOINTS];
        state.setup = false;
        state.pending_in = [false; ENDPOINTS];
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
        let fixed = match kind {
            EndpointType::Control => 0,
            EndpointType::Interrupt => 1,
            EndpointType::Bulk => 2,
            _ => return Err(UsbError::EndpointOverflow),
        };
        let ep = address.map_or(fixed, |value| value.index());
        if ep != fixed || !(1..=64).contains(&size) {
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
            Self::stop_port();
            let start = crate::boot::milliseconds();
            while crate::boot::milliseconds().saturating_sub(start) < 25 {
                core::hint::spin_loop();
            }
            write(0, 0);
            Self::initialize(state);
            compiler_fence(Ordering::SeqCst);


            #[cfg(not(any(feature = "task", feature = "pmp")))]
            Self::enable_port();
        });
    }

    fn reset(&self) {
        self.with(|state| {
            #[cfg(any(feature = "task", feature = "pmp"))]
            if state.failed {

                return;
            }
            Self::initialize(state);
        });
    }
    fn set_device_address(&self, address: u8) {
        self.with(|_| write(3, address & 0x7f));
    }

    fn write(&self, address: EndpointAddress, data: &[u8]) -> Result<usize> {
        self.with(|state| {
            let ep = address.index();
            if ep >= ENDPOINTS || !address.is_in() || !state.allocated[ep][1] || state.failed {
                return Err(UsbError::InvalidEndpoint);
            }
            if data.len() > 64 {
                return Err(UsbError::BufferOverflow);
            }
            if state.pending_in[ep] {
                return Err(UsbError::WouldBlock);
            }
            let destination = state.memory.packet(ep, true);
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
            if ep >= ENDPOINTS || address.is_in() || !state.allocated[ep][0] || state.failed {
                return Err(UsbError::InvalidEndpoint);
            }
            let length = state.received[ep].ok_or(UsbError::WouldBlock)?;
            if length > data.len() {
                return Err(UsbError::BufferOverflow);
            }
            let source = state.memory.packet(ep, false);
            compiler_fence(Ordering::SeqCst);
            for (index, byte) in data[..length].iter_mut().enumerate() {
                *byte = unsafe { ptr::read_volatile(source.add(index)) };
            }
            state.received[ep] = None;
            if ep == 0 {
                state.setup = false;
            }
            response(ep, false, 0);
            Ok(length)
        })
    }

    fn set_stalled(&self, address: EndpointAddress, stalled: bool) {
        self.with(|state| {
            let ep = address.index();
            if ep >= ENDPOINTS {
                return;
            }
            let input = address.is_in();


            if !stalled && ep != 0 {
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
            address.index() < ENDPOINTS
                && ((read(control(address.index())) >> if address.is_in() { 0 } else { 2 }) & 3)
                    == STALL
        })
    }
    fn suspend(&self) {}
    fn resume(&self) {}

    fn poll(&self) -> PollResult {
        self.with(|state| {
            if state.failed {
                #[cfg(any(feature = "task", feature = "pmp"))]
                if (crate::boot::milliseconds() as u32).wrapping_sub(state.detached_at) >= 100 {
                    write(0, 0);
                    Self::initialize(state);
                    compiler_fence(Ordering::SeqCst);
                    Self::enable_port();
                }
                return PollResult::None;
            }
            let flags = read(6);
            if flags & 0x10 != 0 {
                return Self::fault(state, 1, flags);
            }
            if flags & 1 != 0 {
                write(6, flags);
                return PollResult::Reset;
            }
            if flags & 2 != 0 {
                let status = read(7);
                let length = usize::from(read(8));
                let ep = usize::from(status & 0x0f);
                let token = status & 0x30;


                if ep >= ENDPOINTS
                    && (cfg!(not(any(feature = "task", feature = "pmp")))
                        || matches!(token, 0x00 | 0x20))
                {
                    return Self::fault(state, 2, flags);
                }
                match token {
                    0x00 if flags & 0x40 != 0 => {
                        if length > 64 || state.received[ep].is_some() {
                            return Self::fault(state, 3, flags);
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
                if token != 0x30 {
                    write(6, 2);
                }
                if read(7) & 0x80 != 0 {
                    state.received[0] = Some(8);
                    state.setup = true;
                    state.pending_in[0] = false;
                    state.completed &= !1;
                    write(control(0), 0xc0 | NAK | (NAK << 2));
                    write(6, 2);
                } else if cfg!(any(feature = "task", feature = "pmp")) && token == 0x30 {

                    write(6, 2);
                }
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
            let mut out = u16::from(state.received[0].is_some() && !state.setup);
            for ep in 1..ENDPOINTS {
                out |= u16::from(state.received[ep].is_some()) << ep;
            }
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
