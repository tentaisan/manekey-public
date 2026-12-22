// Modified by ManeKey for the product build. See NOTICE.
#![cfg_attr(not(test), no_std)]
#![allow(async_fn_in_trait)]
#![allow(unsafe_op_in_unsafe_fn)]






// This must go FIRST so that all the other modules see its macros.
mod fmt;

use core::cell::UnsafeCell;
use core::future::poll_fn;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use core::task::Poll;

use embassy_sync::blocking_mutex::raw::{CriticalSectionRawMutex, RawMutex};
use embassy_sync::waitqueue::AtomicWaker;
#[cfg(feature = "embassy-time")]
use embassy_time::{Duration, Instant};
use embassy_usb_driver::{
    Direction, EndpointAddress, EndpointAllocError, EndpointError, EndpointIn, EndpointInfo, EndpointOut, EndpointType,
    Event, Unsupported,
};

use crate::fmt::Bytes;

pub mod otg_v1;




use otg_v1::{Otg, regs, vals};

// F411 link-only diagnostic: these are raw, coalescing IRQ observations,
// not a transfer token or proof that a particular response was delivered.













pub unsafe fn on_interrupt<M>(r: Otg, state: &State<'_, M>)
where
    M: RawMutex + Copy,
{
    trace!("irq");
    let ep_count = state.endpoint_count();

    let ints = r.gintsts().read();
    #[cfg(feature = "f411-ccid-tracking")]
    if ints.usbrst() {


        for ep in state.ep_states {
            ep.f411.invalidate();
        }
    }
    if ints.wkupint() || ints.usbsusp() || ints.usbrst() || ints.enumdne() || ints.otgint() || ints.srqint() {
        // Mask interrupts and notify `Bus` to process them
        r.gintmsk().write(|w| {
            w.set_iepint(true);
            w.set_oepint(true);
            w.set_rxflvlm(true);
        });
        state.bus_waker.wake();
    }

    // Handle RX
    while r.gintsts().read().rxflvl() {
        let status = r.grxstsp().read();
        trace!("=== status {:08x}", status.0);
        let ep_num = status.epnum() as usize;
        let len = status.bcnt() as usize;

        assert!(ep_num < ep_count);

        match status.pktstsd() {
            vals::Pktstsd::SETUP_DATA_RX => {
                trace!("SETUP_DATA_RX");
                assert!(len == 8, "invalid SETUP packet length={}", len);
                assert!(ep_num == 0, "invalid SETUP packet endpoint={}", ep_num);

                // flushing TX if something stuck in control endpoint
                if r.dieptsiz(ep_num).read().pktcnt() != 0 {
                    flush_tx_fifo(r, ep_num as _);
                }

                let data = &state.cp_state.setup_data;
                data[0].store(r.fifo(0).read().data(), Ordering::Relaxed);
                data[1].store(r.fifo(0).read().data(), Ordering::Relaxed);
            }
            vals::Pktstsd::OUT_DATA_RX => {
                trace!("OUT_DATA_RX ep={} len={}", ep_num, len);

                if accepts_out_packet(&state.ep_states[ep_num]) {
                    // SAFETY: Buffer size is allocated to be equal to endpoint's maximum packet size
                    // We trust the peripheral to not exceed its configured MPSIZ
                    let buf =
                        unsafe { core::slice::from_raw_parts_mut(*state.ep_states[ep_num].out_buffer.get(), len) };

                    let mut chunks = buf.chunks_exact_mut(4);
                    for chunk in &mut chunks {
                        // RX FIFO is shared so always read from fifo(0)
                        let mut data = r.fifo(0).read().0;
                        chunk[0] = data as u8;
                        chunk[1] = (data >> 8) as u8;
                        chunk[2] = (data >> 16) as u8;
                        chunk[3] = (data >> 24) as u8;
                        // Clear this explicit staging word before the IRQ returns.
                        unsafe { core::ptr::write_volatile(&mut data, 0) };
                        core::sync::atomic::compiler_fence(Ordering::SeqCst);
                    }
                    let rem = chunks.into_remainder();
                    if !rem.is_empty() {
                        let mut data = r.fifo(0).read().0;
                        for (i, byte) in rem.iter_mut().enumerate() {
                            *byte = (data >> (i * 8)) as u8;
                        }
                        unsafe { core::ptr::write_volatile(&mut data, 0) };
                        core::sync::atomic::compiler_fence(Ordering::SeqCst);
                    }

                    state.ep_states[ep_num].out_size.store(len as u16, Ordering::Release);
                    state.ep_states[ep_num].out_waker.wake();
                } else {
                    error!("ep_out buffer overflow index={}", ep_num);

                    // discard FIFO data
                    let len_words = (len + 3) / 4;
                    for _ in 0..len_words {
                        let mut data = r.fifo(0).read().0;
                        unsafe { core::ptr::write_volatile(&mut data, 0) };
                        core::sync::atomic::compiler_fence(Ordering::SeqCst);
                    }
                }
            }
            vals::Pktstsd::OUT_DATA_DONE => {
                trace!("OUT_DATA_DONE ep={}", ep_num);
            }
            vals::Pktstsd::SETUP_DATA_DONE => {
                trace!("SETUP_DATA_DONE ep={}", ep_num);
            }
            x => trace!("unknown PKTSTS: {}", x.to_bits()),
        }
    }

    // IN endpoint interrupt
    if ints.iepint() {
        let mut ep_mask = r.daint().read().iepint();
        let mut ep_num = 0;

        // Iterate over endpoints while there are non-zero bits in the mask
        while ep_mask != 0 {
            if ep_mask & 1 != 0 {
                let ep_ints = r.diepint(ep_num).read();

                #[cfg(feature = "f411-ccid-tracking")]
                if ep_ints.xfrc() && !ints.usbrst() && ep_num < 32 {


                    if !r.gintsts().read().usbrst() {
                        state.ep_states[ep_num].f411.completed();
                    }
                }

                // clear all
                r.diepint(ep_num).write_value(ep_ints);

                // TXFE is cleared in DIEPEMPMSK
                if ep_ints.txfe() {
                    state.mutex.lock(|| {
                        r.diepempmsk().modify(|w| {
                            w.set_ineptxfem(w.ineptxfem() & !(1 << ep_num));
                        });
                    });
                }

                state.ep_states[ep_num].in_waker.wake();
                trace!("in ep={} irq val={:08x}", ep_num, ep_ints.0);
            }

            ep_mask >>= 1;
            ep_num += 1;
        }
    }

    // out endpoint interrupt
    if ints.oepint() {
        trace!("oepint");
        let mut ep_mask = r.daint().read().oepint();
        let mut ep_num = 0;

        // Iterate over endpoints while there are non-zero bits in the mask
        while ep_mask != 0 {
            if ep_mask & 1 != 0 {
                let ep_ints = r.doepint(ep_num).read();
                // clear all
                r.doepint(ep_num).write_value(ep_ints);

                if ep_ints.stup() {
                    state.cp_state.setup_ready.store(true, Ordering::Release);
                }
                state.ep_states[ep_num].out_waker.wake();
                trace!("out ep={} irq val={:08x}", ep_num, ep_ints.0);
            }

            ep_mask >>= 1;
            ep_num += 1;
        }
    }

    // Incomplete isochronous IN transfer: raised at the end of a periodic frame in which an isochronous IN
    // endpoint still held the packet meant for that frame, i.e. the host did not poll for it.
    if ints.iisoixfr() {
        r.gintsts().write(|w| w.set_iisoixfr(true));
        let frame_number = r.dsts().read().fnsof();
        let frame_is_odd = frame_number & 0x01 == 1;

        // Switch the packet polarity of the endpoints that missed their frame, in the hope that it will be polled for
        // in the next frame.
        for ep_num in (0..ep_count).into_iter().filter(|ep_num| {
            let diepctl = r.diepctl(*ep_num).read();
            // Find iso endpoints
            diepctl.eptyp() == vals::Eptyp::ISOCHRONOUS
                // That have and unsent IN message
                && diepctl.epena()
                // Where the frame polarity matches the current frame
                && diepctl.eonum_dpid() == frame_is_odd
        }) {
            trace!("Unsent message at EOF for ep: {}, frame: {}", ep_num, frame_number);

            let ep_diepctl = r.diepctl(ep_num);

            // Set NAK and disable the endpoint. Do not flush the transmit FIFO: the packet in
            // that FIFO is the packet that this function sends again in the next frame.
            abort_in_endpoint(r, ep_num);

            // Switch the packet polarity
            ep_diepctl.modify(|r| {
                if frame_is_odd {
                    r.set_sd0pid_sevnfrm(true);
                } else {
                    r.set_soddfrm_sd1pid(true);
                }
            });

            // Enable the endpoint again
            ep_diepctl.modify(|w| {
                w.set_cnak(true);
                w.set_epena(true);
            });
        }
    }
}


#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PhyType {



    InternalFullSpeed,



    InternalHighSpeed,

    ExternalFullSpeed,

    ExternalHighSpeed,
}

impl PhyType {

    pub fn internal(&self) -> bool {
        match self {
            PhyType::InternalFullSpeed | PhyType::InternalHighSpeed => true,
            PhyType::ExternalHighSpeed | PhyType::ExternalFullSpeed => false,
        }
    }


    pub fn high_speed(&self) -> bool {
        match self {
            PhyType::InternalFullSpeed | PhyType::ExternalFullSpeed => false,
            PhyType::ExternalHighSpeed | PhyType::InternalHighSpeed => true,
        }
    }

    fn to_dspd(&self) -> vals::Dspd {
        match self {
            PhyType::InternalFullSpeed => vals::Dspd::FULL_SPEED_INTERNAL,
            PhyType::InternalHighSpeed => vals::Dspd::HIGH_SPEED,
            PhyType::ExternalFullSpeed => vals::Dspd::FULL_SPEED_EXTERNAL,
            PhyType::ExternalHighSpeed => vals::Dspd::HIGH_SPEED,
        }
    }
}


const EP_OUT_BUFFER_EMPTY: u16 = u16::MAX;

fn accepts_out_packet(ep: &EpState) -> bool {
    ep.out_enabled.load(Ordering::Acquire)
        && !ep.out_quarantined.load(Ordering::Acquire)
        && ep.out_size.load(Ordering::Acquire) == EP_OUT_BUFFER_EMPTY
}

// Caller holds the USB state mutex, which must exclude its IRQ when the
// endpoint can still receive. The allocation remains valid for the driver.
unsafe fn clear_out_slot(ep: &EpState, capacity: usize) {
    let ptr = unsafe { *ep.out_buffer.get() };
    if !ptr.is_null() {
        for i in 0..capacity {
            unsafe { core::ptr::write_volatile(ptr.add(i), 0) };
        }
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
    ep.out_size.store(EP_OUT_BUFFER_EMPTY, Ordering::Release);
}

// Caller holds the USB state mutex, excluding the receive IRQ.
unsafe fn fail_closed_out(ep: &EpState, capacity: Option<usize>) {
    ep.out_quarantined.store(true, Ordering::Release);
    ep.out_enabled.store(false, Ordering::Release);
    if let Some(capacity) = capacity {
        unsafe { clear_out_slot(ep, capacity) };
    }
}



pub struct OutQuarantineHandle<'d, M: RawMutex + Copy> {
    state: State<'d, M>,
    index: usize,
}

impl<M: RawMutex + Copy> OutQuarantineHandle<'_, M> {

    pub fn quarantine(&self) -> bool {
        self.state.mutex.lock(|| {
            let Some(config) = self.state.ep_alloc_get(Direction::Out, self.index) else {
                return false;
            };
            let ep = &self.state.ep_states[self.index];
            ep.out_quarantined.store(true, Ordering::Release);
            unsafe { clear_out_slot(ep, config.max_packet_size as usize) };
            true
        })
    }
}


pub struct AllocatedOutQuarantine<'d, M: RawMutex + Copy> {
    state: &'d EpState,
    capacity: usize,
    mutex: M,
    regs: Otg,
}

impl<M: RawMutex + Copy> AllocatedOutQuarantine<'_, M> {

    pub fn generation(&self) -> u32 {
        self.state.out_generation.load(Ordering::Acquire)
    }


    pub fn process_if_generation(&self, generation: u32, action: &mut dyn FnMut()) -> bool {
        self.mutex.lock(|| {
            if generation == u32::MAX || self.generation() != generation
                || self.regs.gintsts().read().usbrst()
            {
                return false;
            }
            action();
            true
        })
    }


    pub fn disconnect_if_generation(&self, generation: u32) -> bool {
        self.mutex.lock(|| {
            if generation == u32::MAX || self.generation() != generation
                || self.regs.gintsts().read().usbrst()
            {
                return false;
            }
            self.regs.dctl().modify(|w| w.set_sdis(true));
            self.state.out_quarantined.store(true, Ordering::Release);
            unsafe { clear_out_slot(self.state, self.capacity) };
            true
        })
    }



    pub fn disconnect_terminal(&self) {
        self.mutex.lock(|| {
            self.regs.dctl().modify(|w| w.set_sdis(true));
            self.state.out_quarantined.store(true, Ordering::Release);
            unsafe { clear_out_slot(self.state, self.capacity) };
        });
    }

    pub fn quarantine_if_generation(&self, generation: u32) -> bool {
        self.mutex.lock(|| {
            if generation == u32::MAX || self.generation() != generation {
                return false;
            }
            self.state.out_quarantined.store(true, Ordering::Release);
            unsafe { clear_out_slot(self.state, self.capacity) };
            true
        })
    }


    pub fn quarantined_slot_is_clear(&self, generation: u32) -> bool {
        self.mutex.lock(|| {
            if generation == u32::MAX || self.generation() != generation
                || !self.state.out_quarantined.load(Ordering::Acquire)
                || self.state.out_size.load(Ordering::Acquire) != EP_OUT_BUFFER_EMPTY
            {
                return false;
            }
            let ptr = unsafe { *self.state.out_buffer.get() };
            if ptr.is_null() { return false; }
            (0..self.capacity).all(|i| unsafe { core::ptr::read_volatile(ptr.add(i)) == 0 })
        })
    }
}

struct EpState {
    in_waker: AtomicWaker,
    out_waker: AtomicWaker,


    out_buffer: UnsafeCell<*mut u8>,
    out_size: AtomicU16,
    // A cancelled secret input remains disabled until the next USB reset.
    out_quarantined: AtomicBool,
    out_generation: AtomicU32,
    // Written once during endpoint allocation (before Driver::start), read-only afterward.
    in_alloc: UnsafeCell<Option<EndpointData>>,
    out_alloc: UnsafeCell<Option<EndpointData>>,



    in_enabled: AtomicBool,
    out_enabled: AtomicBool,
    #[cfg(feature = "f411-ccid-tracking")]
    f411: F411Tracker,
}

// This diagnostic tracker is not qualified as a Flash or USB safety gate.
#[cfg(feature = "f411-ccid-tracking")]
struct F411Tracker {
    next: AtomicU32,
    active: AtomicU32,
    complete: AtomicU32,
    poisoned: AtomicBool,
    reset_epoch: AtomicU32,
    attempted_since_reset: AtomicBool,
    reset_exhausted: AtomicBool,
}

// EPENA can clear before the interrupt handler records and clears XFRC.
// Do not arm a new tracked write until that observation has been consumed.
#[cfg(feature = "f411-ccid-tracking")]
fn f411_previous_write_ready(enabled: bool, xfrc: bool, reset: bool) -> bool {
    !enabled && !xfrc && !reset
}

#[cfg(feature = "f411-ccid-tracking")]
impl F411Tracker {
    const fn new() -> Self {
        Self { next: AtomicU32::new(0), active: AtomicU32::new(0), complete: AtomicU32::new(0), poisoned: AtomicBool::new(false), reset_epoch: AtomicU32::new(0), attempted_since_reset: AtomicBool::new(true), reset_exhausted: AtomicBool::new(false) }
    }
    fn invalidate(&self) {
        self.poisoned.store(true, Ordering::Release);
        self.active.store(0, Ordering::Release);
    }
    fn reinitialize(&self) {
        self.active.store(0, Ordering::Release);
        self.complete.store(0, Ordering::Release);
        let Some(epoch) = self.reset_epoch.load(Ordering::Relaxed).checked_add(1) else {
            self.reset_exhausted.store(true, Ordering::Release);
            self.invalidate();
            return;
        };
        self.reset_epoch.store(epoch, Ordering::Release);
        self.attempted_since_reset.store(false, Ordering::Release);
        self.poisoned.store(false, Ordering::Release);
    }
    fn arm(&self, stale: bool) {
        self.attempted_since_reset.store(true, Ordering::Release);
        let active = self.active.load(Ordering::Acquire);
        if stale || self.poisoned.load(Ordering::Acquire)
            || (active != 0 && self.complete.load(Ordering::Acquire) != active) {
            self.invalidate();
            return;
        }
        let Some(next) = self.next.load(Ordering::Relaxed).checked_add(1) else {
            self.invalidate();
            return;
        };
        self.next.store(next, Ordering::Relaxed);
        self.active.store(next, Ordering::Release);
    }
    fn completed(&self) {
        let token = self.active.load(Ordering::Acquire);
        if token != 0 && !self.poisoned.load(Ordering::Acquire) {
            self.complete.store(token, Ordering::Release);
        }
    }
    fn acknowledge_reset(&self, last: u32, hardware_idle: bool) -> Option<u32> {
        let epoch = self.reset_epoch.load(Ordering::Acquire);
        if epoch == 0 || epoch <= last || !hardware_idle || self.reset_exhausted.load(Ordering::Acquire)
            || self.attempted_since_reset.load(Ordering::Acquire)
            || self.active.load(Ordering::Acquire) != 0 {
            return None;
        }
        self.poisoned.store(false, Ordering::Release);
        Some(epoch)
    }
    fn completed_and_idle(&self, hardware_idle: bool) -> bool {
        let active = self.active.load(Ordering::Acquire);
        hardware_idle && active != 0 && self.complete.load(Ordering::Acquire) == active
            && !self.poisoned.load(Ordering::Acquire) && !self.reset_exhausted.load(Ordering::Acquire)
    }
}

// SAFETY: `out_buffer` access is synchronized via `out_size`. `in_alloc`/`out_alloc` are written
// only during endpoint allocation before the USB stack starts; afterward they are read-only.
unsafe impl Send for EpState {}
unsafe impl Sync for EpState {}

struct ControlPipeSetupState {

    setup_data: [AtomicU32; 2],
    setup_ready: AtomicBool,
}

#[derive(Debug, Clone, Copy)]
struct EndpointData {
    ep_type: EndpointType,
    max_packet_size: u16,
    fifo_size_words: u16,
    tx_fifo: u8,
}





pub struct State<'d, M = CriticalSectionRawMutex>
where
    M: RawMutex + Copy,
{
    cp_state: &'d ControlPipeSetupState,
    ep_states: &'d [EpState],
    bus_waker: &'d AtomicWaker,
    mutex: M,
}

impl<'d, M> Clone for State<'d, M>
where
    M: RawMutex + Copy,
{
    fn clone(&self) -> Self {
        Self {
            cp_state: self.cp_state,
            ep_states: self.ep_states,
            bus_waker: self.bus_waker,
            mutex: self.mutex,
        }
    }
}

impl<'d, M> Copy for State<'d, M> where M: RawMutex + Copy {}

impl<M> State<'_, M>
where
    M: RawMutex + Copy,
{

    pub fn endpoint_count(&self) -> usize {
        self.ep_states.len()
    }

    fn tx_fifo_in_use(&self, fifo: u8) -> bool {
        (0..self.endpoint_count()).any(|i| self.ep_alloc_get(Direction::In, i).is_some_and(|ep| ep.tx_fifo == fifo))
    }

    fn alloc_tx_fifo(&self, ep_index: usize, tx_fifo_count: u8) -> Option<u8> {
        if tx_fifo_count == 0 {
            return None;
        }
        if ep_index == 0 {
            (!self.tx_fifo_in_use(0)).then_some(0)
        } else {
            (1..tx_fifo_count).find(|&fifo| !self.tx_fifo_in_use(fifo))
        }
    }
}

impl<'d, M> State<'d, M>
where
    M: RawMutex + Copy,
{
    pub(crate) fn ep_alloc_get(&self, dir: Direction, index: usize) -> Option<&EndpointData> {
        unsafe {
            match dir {
                Direction::In => (*self.ep_states[index].in_alloc.get()).as_ref(),
                Direction::Out => (*self.ep_states[index].out_alloc.get()).as_ref(),
            }
        }
    }

    pub(crate) fn ep_fifo_size_in(&self) -> u16 {
        (0..self.endpoint_count())
            .filter_map(|i| self.ep_alloc_get(Direction::In, i))
            .map(|ep| ep.fifo_size_words)
            .sum()
    }

    pub(crate) fn ep_fifo_size_out(&self) -> u16 {
        (0..self.endpoint_count())
            .filter_map(|i| self.ep_alloc_get(Direction::Out, i))
            .map(|ep| ep.fifo_size_words)
            .sum()
    }

    pub(crate) fn ep_irq_mask_in(&self) -> u16 {
        (0..self.endpoint_count()).fold(0, |mask, i| {
            if self.ep_alloc_get(Direction::In, i).is_some() {
                mask | (1 << i)
            } else {
                mask
            }
        })
    }

    pub(crate) fn ep_irq_mask_out(&self) -> u16 {
        (0..self.endpoint_count()).fold(0, |mask, i| {
            if self.ep_alloc_get(Direction::Out, i).is_some() {
                mask | (1 << i)
            } else {
                mask
            }
        })
    }




    pub(crate) unsafe fn alloc_slot_write(&self, dir: Direction, index: usize, data: EndpointData) {
        match dir {
            Direction::In => *self.ep_states[index].in_alloc.get() = Some(data),
            Direction::Out => *self.ep_states[index].out_alloc.get() = Some(data),
        }
    }
}


pub struct StateStorage<const EP_COUNT: usize, M = CriticalSectionRawMutex>
where
    M: RawMutex + Copy,
{
    cp_state: ControlPipeSetupState,
    ep_states: [EpState; EP_COUNT],
    bus_waker: AtomicWaker,
    mutex: M,
}

impl<const EP_COUNT: usize, M> StateStorage<EP_COUNT, M>
where
    M: RawMutex + Copy,
{

    pub const fn new(mutex: M) -> Self {
        Self {
            cp_state: ControlPipeSetupState {
                setup_data: [const { AtomicU32::new(0) }; 2],
                setup_ready: AtomicBool::new(false),
            },
            ep_states: [const {
                EpState {
                    in_waker: AtomicWaker::new(),
                    out_waker: AtomicWaker::new(),
                    out_buffer: UnsafeCell::new(0 as _),
                    out_size: AtomicU16::new(EP_OUT_BUFFER_EMPTY),
                    out_quarantined: AtomicBool::new(false),
                    out_generation: AtomicU32::new(0),
                    in_alloc: UnsafeCell::new(None),
                    out_alloc: UnsafeCell::new(None),
                    in_enabled: AtomicBool::new(false),
                    out_enabled: AtomicBool::new(false),
                    #[cfg(feature = "f411-ccid-tracking")]
                    f411: F411Tracker::new(),
                }
            }; EP_COUNT],
            bus_waker: AtomicWaker::new(),
            mutex,
        }
    }


    pub fn as_state(&self) -> State<'_, M> {
        State {
            cp_state: &self.cp_state,
            ep_states: self.ep_states.as_slice(),
            bus_waker: &self.bus_waker,
            mutex: self.mutex,
        }
    }
}


#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Config {














    pub vbus_detection: bool,









    pub vbus_valid_override: bool,







    pub xcvrdly: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            vbus_detection: false,
            vbus_valid_override: false,
            xcvrdly: false,
        }
    }
}


pub struct Driver<'d, M = CriticalSectionRawMutex>
where
    M: RawMutex + Copy,
{
    config: Config,
    ep_out_buffer: &'d mut [u8],
    ep_out_buffer_offset: usize,
    instance: OtgInstance<'d, M>,
}

impl<'d, M> Driver<'d, M>
where
    M: RawMutex + Copy,
{









    pub fn new(ep_out_buffer: &'d mut [u8], instance: OtgInstance<'d, M>, config: Config) -> Self {
        Self {
            config,
            ep_out_buffer,
            ep_out_buffer_offset: 0,
            instance,
        }
    }





    pub fn out_quarantine_handle(&self, index: usize) -> Option<OutQuarantineHandle<'d, M>> {
        (index != 0 && index < self.instance.state.endpoint_count()).then_some(OutQuarantineHandle {
            state: self.instance.state,
            index,
        })
    }


    fn allocated_fifo_words(&self) -> u16 {
        let st = self.instance.state;
        self.instance.extra_rx_fifo_words + st.ep_fifo_size_out() + st.ep_fifo_size_in()
    }


    fn alloc_endpoint<D: Dir>(
        &mut self,
        ep_type: EndpointType,
        ep_addr: Option<EndpointAddress>,
        max_packet_size: u16,
        interval_ms: u8,
    ) -> Result<Endpoint<'d, D, M>, EndpointAllocError> {
        trace!(
            "allocating type={:?} mps={:?} interval_ms={}, dir={:?}",
            ep_type,
            max_packet_size,
            interval_ms,
            D::dir()
        );

        if D::dir() == Direction::Out {
            if self.ep_out_buffer_offset + max_packet_size as usize > self.ep_out_buffer.len() {
                error!("Not enough endpoint out buffer capacity");
                return Err(EndpointAllocError);
            }
        };

        let fifo_size_words = match D::dir() {
            Direction::Out => (max_packet_size + 3) / 4,
            // INEPTXFD requires minimum size of 16 words
            Direction::In => u16::max((max_packet_size + 3) / 4, 16),
        };

        if fifo_size_words + self.allocated_fifo_words() > self.instance.fifo_depth_words {
            error!("Not enough FIFO capacity");
            return Err(EndpointAllocError);
        }

        let dir = D::dir();
        let st = self.instance.state;
        let endpoint_count = st.endpoint_count();
        let tx_fifo_count = self.instance.tx_fifo_count;

        // Find endpoint slot
        let index = if let Some(addr) = ep_addr {
            // Use the specified endpoint address
            let requested_index = addr.index();
            if requested_index >= endpoint_count {
                return Err(EndpointAllocError);
            }
            if requested_index == 0 && ep_type != EndpointType::Control {
                return Err(EndpointAllocError); // EP0 is reserved for control
            }
            if st.ep_alloc_get(dir, requested_index).is_some() {
                return Err(EndpointAllocError); // Already allocated
            }
            requested_index
        } else {
            // Find any free endpoint slot
            let found = (0..endpoint_count).find(|&i| {
                if i == 0 && ep_type != EndpointType::Control {
                    // reserved for control pipe
                    false
                } else {
                    st.ep_alloc_get(dir, i).is_none()
                }
            });
            match found {
                Some(i) => i,
                None => {
                    error!("No free endpoints available");
                    return Err(EndpointAllocError);
                }
            }
        };

        let tx_fifo = if dir == Direction::In {
            match st.alloc_tx_fifo(index, tx_fifo_count) {
                Some(fifo) => fifo,
                None => {
                    error!("No free TX FIFO");
                    return Err(EndpointAllocError);
                }
            }
        } else {
            0
        };

        unsafe {
            st.alloc_slot_write(
                dir,
                index,
                EndpointData {
                    ep_type,
                    max_packet_size,
                    fifo_size_words,
                    tx_fifo,
                },
            );
        };

        trace!("  index={}", index);

        let ep_state = &self.instance.state.ep_states[index];
        if D::dir() == Direction::Out {
            // Buffer capacity check was done above, now allocation cannot fail
            unsafe {
                *ep_state.out_buffer.get() = self.ep_out_buffer.as_mut_ptr().offset(self.ep_out_buffer_offset as _);
            }
            self.ep_out_buffer_offset += max_packet_size as usize;
        }

        Ok(Endpoint {
            _phantom: PhantomData,
            regs: self.instance.regs,
            mutex: self.instance.state.mutex,
            state: ep_state,
            #[cfg(feature = "f411-ccid-tracking")]
            f411_ep_states: self.instance.state.ep_states,
            #[cfg(feature = "f411-ccid-tracking")]
            f411_cp_state: self.instance.state.cp_state,
            info: EndpointInfo {
                addr: EndpointAddress::from_parts(index, D::dir()),
                ep_type,
                max_packet_size,
                interval_ms,
            },
        })
    }
}

impl<'d, M> embassy_usb_driver::Driver<'d> for Driver<'d, M>
where
    M: RawMutex + Copy + 'd,
{
    type EndpointOut = Endpoint<'d, Out, M>;
    type EndpointIn = Endpoint<'d, In, M>;
    type ControlPipe = ControlPipe<'d, M>;
    type Bus = Bus<'d, M>;

    fn alloc_endpoint_in(
        &mut self,
        ep_type: EndpointType,
        ep_addr: Option<EndpointAddress>,
        max_packet_size: u16,
        interval_ms: u8,
    ) -> Result<Self::EndpointIn, EndpointAllocError> {
        self.alloc_endpoint(ep_type, ep_addr, max_packet_size, interval_ms)
    }

    fn alloc_endpoint_out(
        &mut self,
        ep_type: EndpointType,
        ep_addr: Option<EndpointAddress>,
        max_packet_size: u16,
        interval_ms: u8,
    ) -> Result<Self::EndpointOut, EndpointAllocError> {
        self.alloc_endpoint(ep_type, ep_addr, max_packet_size, interval_ms)
    }

    fn start(mut self, control_max_packet_size: u16) -> (Self::Bus, Self::ControlPipe) {
        let ep_out = self
            .alloc_endpoint(EndpointType::Control, None, control_max_packet_size, 0)
            .unwrap();
        let ep_in = self
            .alloc_endpoint(EndpointType::Control, None, control_max_packet_size, 0)
            .unwrap();
        assert_eq!(ep_out.info.addr.index(), 0);
        assert_eq!(ep_in.info.addr.index(), 0);

        trace!("start");

        let regs = self.instance.regs;
        let setup_state = self.instance.state.cp_state;
        let mutex = self.instance.state.mutex;
        (
            Bus {
                config: self.config,
                inited: false,
                instance: self.instance,
            },
            ControlPipe {
                max_packet_size: control_max_packet_size,
                setup_state,
                ep_out,
                ep_in,
                regs,
                mutex,
            },
        )
    }
}





#[cfg(feature = "embassy-time")]
const HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(10);


const TX_FIFO_ALL: u8 = 0x10;






fn wait_for(mut cond: impl FnMut() -> bool) -> bool {
    #[cfg(feature = "embassy-time")]
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    loop {
        if cond() {
            return true;
        }

        #[cfg(feature = "embassy-time")]
        if Instant::now() >= deadline {
            return false;
        }
    }
}


fn flush_tx_fifo(regs: Otg, txfnum: u8) {
    regs.grstctl().write(|w| {
        w.set_txfflsh(true);
        w.set_txfnum(txfnum);
    });
    if !wait_for(|| !regs.grstctl().read().txfflsh()) {
        warn!("timeout during the flush of tx fifo {}", txfnum);
    }
}


fn flush_rx_fifo(regs: Otg) {
    regs.grstctl().write(|w| w.set_rxfflsh(true));
    if !wait_for(|| !regs.grstctl().read().rxfflsh()) {
        warn!("timeout during the flush of the rx fifo");
    }
}









fn abort_in_endpoint(regs: Otg, index: usize) {
    let ctl = regs.diepctl(index);
    let int = regs.diepint(index);

    ctl.modify(|w| w.set_snak(true));
    if !wait_for(|| int.read().inepne()) {
        warn!("timeout during the wait for inepne on in ep={}", index);
    }

    ctl.modify(|w| {
        w.set_snak(true);
        w.set_epdis(true);
    });
    if !wait_for(|| int.read().epdisd()) {
        warn!("timeout during the wait for epdisd on in ep={}", index);
    }
    int.write(|w| w.set_epdisd(true));
}




















fn out_stop_sequence(
    request_nak: impl FnOnce() -> bool,
    disable: impl FnOnce() -> bool,
    release_nak: impl FnOnce(),
) -> bool {
    if !request_nak() || !disable() {
        return false;
    }
    release_nak();
    true
}

fn abort_out_endpoint(regs: Otg, index: usize) -> bool {
    let ctl = regs.doepctl(index);
    let int = regs.doepint(index);

    out_stop_sequence(
        || {
            regs.dctl().modify(|w| w.set_sgonak(true));
            let ok = wait_for(|| regs.gintsts().read().goutnakeff());
            if !ok { warn!("timeout during the wait for goutnakeff on out ep={}", index); }
            ok
        },
        || {
            ctl.modify(|w| { w.set_snak(true); w.set_epdis(true); });
            // The interrupt handler may clear EPDISD before this loop observes it.
            let ok = wait_for(|| int.read().epdisd() || !ctl.read().epena());
            if ok { int.write(|w| w.set_epdisd(true)); }
            else { warn!("timeout during the wait for epdisd on out ep={}", index); }
            ok
        },
        || regs.dctl().modify(|w| w.set_cgonak(true)),
    )
}





fn has_data_toggle(ep_type: EndpointType) -> bool {
    matches!(ep_type, EndpointType::Bulk | EndpointType::Interrupt)
}


pub struct Bus<'d, M = CriticalSectionRawMutex>
where
    M: RawMutex + Copy,
{
    config: Config,
    instance: OtgInstance<'d, M>,
    inited: bool,
}

impl<'d, M> Bus<'d, M>
where
    M: RawMutex + Copy,
{
    fn restore_irqs(&mut self) {
        self.instance.regs.gintmsk().write(|w| {
            w.set_usbrst(true);
            w.set_enumdnem(true);
            w.set_usbsuspm(true);
            w.set_wuim(true);
            w.set_iepint(true);
            w.set_oepint(true);
            w.set_rxflvlm(true);
            w.set_srqim(true);
            w.set_otgint(true);
            w.set_iisoixfrm(true);
        });
    }


    pub fn phy_type(&self) -> PhyType {
        self.instance.phy_type
    }


    pub fn core_soft_reset(&mut self) {
        let r = self.instance.regs;

        // Wait for AHB idle
        while !r.grstctl().read().ahbidl() {}

        r.grstctl().write(|w| {
            w.set_csrst(true);
        });

        // Wait until the reset done
        loop {
            let grstctl = r.grstctl().read();
            if !grstctl.csrst() || grstctl.csrstdone() {
                break;
            }
        }

        // On synchronous-reset cores, CSRSTDONE is W1C. Preserve it in the writeback so it gets cleared.
        r.grstctl().modify(|w| {
            w.set_csrst(false);
        });
    }


    pub fn configure_as_device(&mut self) {
        let r = self.instance.regs;
        let phy_type = self.instance.phy_type;

        // Read PHY data width from GHWCFG4:
        // 0 = 8-bit only, 1 = 16-bit only, 2 = software selectable (default to 8-bit)
        let hw_width = r.hwcfg4().read().utmi_phy_data_width();
        r.gusbcfg().write(|w| {
            // Force device mode
            w.set_fdmod(true);

            match phy_type {
                PhyType::InternalFullSpeed => {
                    // Select embedded FS PHY
                    w.set_physel(true);
                    w.set_ulpi_utmi_sel(false);
                    w.set_phyif(false);
                }
                PhyType::InternalHighSpeed => {
                    // Select UTMI+ PHY, determine data width from hardware
                    w.set_physel(false);
                    w.set_ulpi_utmi_sel(false);
                    w.set_phyif(hw_width == 1);
                    // Disable ULPI-specific settings
                    w.set_ulpievbusd(false);
                    w.set_ulpievbusi(false);
                    w.set_ulpifsls(false);
                    w.set_ulpicsm(false);
                }
                PhyType::ExternalFullSpeed | PhyType::ExternalHighSpeed => {
                    // Select ULPI external PHY, single data rate
                    w.set_physel(false);
                    w.set_ulpi_utmi_sel(true);
                    w.set_phyif(false);
                    w.set_ddr_sel(false);
                    // Disable external VBUS source
                    w.set_ulpievbusd(false);
                    w.set_ulpievbusi(false);
                    // Disable ULPI FS/LS mode
                    w.set_ulpifsls(false);
                    w.set_ulpicsm(false);
                }
            }
        });

        // Wait for device mode ready
        while r.gintsts().read().cmod() {}
    }



    pub fn config_v1(&mut self) {
        let r = self.instance.regs;
        let phy_type = self.instance.phy_type;
        assert!(phy_type != PhyType::InternalHighSpeed);

        r.gccfg_v1().modify(|w| {
            // Enable internal full-speed PHY, logic is inverted
            w.set_pwrdwn(phy_type.internal());
        });

        // F429-like chips have the GCCFG.NOVBUSSENS bit
        r.gccfg_v1().modify(|w| {
            w.set_novbussens(!self.config.vbus_detection);
            w.set_vbusasen(false);
            w.set_vbusbsen(self.config.vbus_detection);
            w.set_sofouten(false);
        });
    }



    pub fn config_v2v3(&mut self) {
        let r = self.instance.regs;
        let phy_type = self.instance.phy_type;

        // F446-like chips have the GCCFG.VBDEN bit with the opposite meaning
        r.gccfg_v2().modify(|w| {
            // Enable internal full-speed PHY, logic is inverted
            w.set_pwrdwn(phy_type.internal() && !phy_type.high_speed());
            w.set_phyhsen(phy_type.internal() && phy_type.high_speed());
        });

        r.gccfg_v2().modify(|w| {
            w.set_vbden(self.config.vbus_detection);
        });

        // Force B-peripheral session
        r.gotgctl().modify(|w| {
            w.set_bvaloen(!self.config.vbus_detection);
            w.set_bvaloval(true);
        });
    }



    pub fn config_v5(&mut self) {
        let r = self.instance.regs;
        let phy_type = self.instance.phy_type;

        if phy_type == PhyType::InternalHighSpeed {
            r.gccfg_v3().modify(|w| {
                w.set_vbvaloven(!self.config.vbus_detection);
                if !self.config.vbus_valid_override {
                    w.set_vbvaloval(!self.config.vbus_detection);
                }
                w.set_vbden(self.config.vbus_detection);
            });
        } else {
            r.gotgctl().modify(|w| {
                w.set_bvaloen(!self.config.vbus_detection);
                if !self.config.vbus_valid_override {
                    w.set_bvaloval(!self.config.vbus_detection);
                }
            });
            r.gccfg_v3().modify(|w| {
                w.set_vbden(self.config.vbus_detection);
            });
        }
    }

    fn init(&mut self) {
        let r = self.instance.regs;
        let phy_type = self.instance.phy_type;

        // Soft disconnect.
        r.dctl().write(|w| w.set_sdis(true));

        // Set speed.
        r.dcfg().write(|w| {
            w.set_pfivl(vals::Pfivl::FRAME_INTERVAL_80);
            w.set_dspd(phy_type.to_dspd());
            if self.config.xcvrdly {
                w.set_xcvrdly(true);
            }
        });

        // Unmask transfer complete EP interrupt
        r.diepmsk().write(|w| {
            w.set_xfrcm(true);
        });

        // Unmask SETUP received EP interrupt
        r.doepmsk().write(|w| {
            w.set_stupm(true);
        });

        // Unmask and clear core interrupts
        self.restore_irqs();
        r.gintsts().write_value(regs::Gintsts(0xFFFF_FFFF));

        // Unmask global interrupt
        r.gahbcfg().write(|w| {
            w.set_gint(true); // unmask global interrupt
        });

        // Connect
        r.dctl().write(|w| w.set_sdis(false));
    }

    fn init_fifo(&mut self) {
        trace!("init_fifo");

        let regs = self.instance.regs;
        // Configure RX fifo size. All endpoints share the same FIFO area.
        let st = self.instance.state;
        // ERRATA NOTE: Don't interrupt FIFOs being written to. The interrupt
        // handler COULD interrupt us here and do FIFO operations, so ensure
        // the interrupt does not occur.
        st.mutex.lock(|| {
            let rx_fifo_size_words = self.instance.extra_rx_fifo_words + st.ep_fifo_size_out();
            trace!("configuring rx fifo size={}", rx_fifo_size_words);

            regs.grxfsiz().modify(|w| w.set_rxfd(rx_fifo_size_words));

            // Configure TX (USB in direction) fifo size for each endpoint
            let mut fifo_top = rx_fifo_size_words;
            for i in 0..st.endpoint_count() {
                if let Some(ep) = st.ep_alloc_get(Direction::In, i) {
                    trace!(
                        "configuring tx fifo ep={}, fifo={}, offset={}, size={}",
                        i, ep.tx_fifo, fifo_top, ep.fifo_size_words
                    );

                    let dieptxf = if ep.tx_fifo == 0 {
                        regs.dieptxf0()
                    } else {
                        regs.dieptxf(ep.tx_fifo as usize - 1)
                    };

                    dieptxf.write(|w| {
                        w.set_fd(ep.fifo_size_words);
                        w.set_sa(fifo_top);
                    });

                    fifo_top += ep.fifo_size_words;
                }
            }

            assert!(
                fifo_top <= self.instance.fifo_depth_words,
                "FIFO allocations exceeded maximum capacity"
            );

            // Flush fifos, separately
            flush_tx_fifo(regs, TX_FIFO_ALL);
            flush_rx_fifo(regs);
        });
    }

    fn configure_endpoints(&mut self) {
        trace!("configure_endpoints");

        let regs = self.instance.regs;
        let st = self.instance.state;

        // Discard the data that the device received before the reset. The FIFOs are empty now.
        // A packet or a SETUP in these buffers is from the previous session. If the software
        // keeps this data, the stack receives it as data from after the reset.
        st.cp_state.setup_ready.store(false, Ordering::Release);
        st.mutex.lock(|| {
            for (index, ep) in st.ep_states.iter().enumerate() {
                ep.out_enabled.store(false, Ordering::Release);
                if let Some(config) = st.ep_alloc_get(Direction::Out, index) {
                    unsafe { clear_out_slot(ep, config.max_packet_size as usize) };
                }
                let current = ep.out_generation.load(Ordering::Relaxed);
                let next = current.saturating_add(1);
                ep.out_generation.store(next, Ordering::Release);
                ep.out_quarantined.store(next == u32::MAX, Ordering::Release);
                #[cfg(feature = "f411-ccid-tracking")]
                ep.f411.reinitialize();
            }
        });

        // Configure IN endpoints
        for index in 0..st.endpoint_count() {
            if let Some(ep) = st.ep_alloc_get(Direction::In, index) {
                st.mutex.lock(|| {
                    // A write of 0 to EPENA does not stop a transfer. If the connection stopped
                    // during a transfer, EPENA stays set, and it stays set through each
                    // subsequent reset. The endpoint then does not operate again. For endpoint
                    // 0 this makes the device permanently unusable.
                    if regs.diepctl(index).read().epena() {
                        abort_in_endpoint(regs, index);
                        flush_tx_fifo(regs, ep.tx_fifo);
                    }

                    regs.diepctl(index).write(|w| {
                        if index == 0 {
                            w.set_mpsiz(ep0_mpsiz(ep.max_packet_size));
                        } else {
                            w.set_mpsiz(ep.max_packet_size);
                            w.set_eptyp(to_eptyp(ep.ep_type));
                            w.set_sd0pid_sevnfrm(true);
                            w.set_txfnum(ep.tx_fifo);
                            w.set_snak(true);
                        }
                    });
                });
                // Mirror USBAEP: hardwired on for EP0, cleared by the write above for the rest.
                st.ep_states[index].in_enabled.store(index == 0, Ordering::Release);
            }
        }

        // Configure OUT endpoints
        for index in 0..st.endpoint_count() {
            if let Some(ep) = st.ep_alloc_get(Direction::Out, index) {
                st.mutex.lock(|| {
                    regs.doepctl(index).write(|w| {
                        if index == 0 {
                            w.set_mpsiz(ep0_mpsiz(ep.max_packet_size));
                        } else {
                            w.set_mpsiz(ep.max_packet_size);
                            w.set_eptyp(to_eptyp(ep.ep_type));
                            w.set_sd0pid_sevnfrm(true);
                        }
                    });

                    regs.doeptsiz(index).modify(|w| {
                        w.set_xfrsiz(ep.max_packet_size as _);
                        if index == 0 {
                            w.set_rxdpid_stupcnt(3);
                        } else {
                            w.set_pktcnt(1);
                        }
                    });

                    if index == 0 {
                        regs.doepctl(index).modify(|w| {
                            w.set_epena(true);
                            w.set_cnak(true);
                        });
                    }
                });
                // Mirror USBAEP: hardwired on for EP0, cleared by the write above for the rest.
                st.ep_states[index].out_enabled.store(index == 0, Ordering::Release);
            }
        }

        // Enable IRQs for allocated endpoints
        regs.daintmsk().modify(|w| {
            w.set_iepm(st.ep_irq_mask_in());
            w.set_oepm(st.ep_irq_mask_out());
        });

        // The stores above disabled each endpoint that is not endpoint 0. Wake the futures that
        // wait on these endpoints. The futures then read the new value and report `Disabled`. If
        // the software does not wake them, they continue to wait with data from the previous
        // session.
        for ep in st.ep_states {
            ep.in_waker.wake();
            ep.out_waker.wake();
        }
    }

    fn disable_all_endpoints(&mut self) {
        let regs = self.instance.regs;
        let st = self.instance.state;

        // This function runs when the bus power is no longer present. Thus it does not use the
        // stop sequences of [`abort_in_endpoint`] and [`abort_out_endpoint`]: the core cannot
        // complete a handshake without a bus, and each wait would use all of its timeout. It is
        // also not necessary to stop the transfers, because the connection is no longer present.
        //
        // A stale EPENA can stay set on an endpoint. For an IN endpoint, `configure_endpoints`
        // clears it at the next reset. For an OUT endpoint it stays set, but it has no effect:
        // USBAEP is clear, thus the endpoint is not active, `configure_endpoints` programs
        // DOEPTSIZ again, and `endpoint_set_enabled` sets EPENA again when it primes the
        // endpoint.
        for i in 0..st.endpoint_count() {
            #[cfg(feature = "f411-ccid-tracking")]
            st.ep_states[i].f411.invalidate();
            st.mutex.lock(|| {
                regs.diepctl(i).modify(|w| w.set_usbaep(false));
                regs.doepctl(i).modify(|w| w.set_usbaep(false));
                st.ep_states[i].out_enabled.store(false, Ordering::Release);
                if let Some(ep) = st.ep_alloc_get(Direction::Out, i) {
                    unsafe { clear_out_slot(&st.ep_states[i], ep.max_packet_size as usize) };
                }
            });

            st.ep_states[i].in_enabled.store(false, Ordering::Release);
            st.ep_states[i].out_enabled.store(false, Ordering::Release);
            // Wake the futures that wait on these endpoints, so that they report `Disabled`.
            st.ep_states[i].in_waker.wake();
            st.ep_states[i].out_waker.wake();
        }
    }


    pub fn init_device(&mut self) {
        if !self.inited {
            self.init();
            self.inited = true;
        }
    }


    pub fn deinit_device(&mut self) {
        if self.inited {
            self.inited = false;
            let st = self.instance.state;
            st.mutex.lock(|| for (index, ep) in st.ep_states.iter().enumerate() {
                #[cfg(feature = "f411-ccid-tracking")]
                ep.f411.invalidate();
                ep.in_enabled.store(false, Ordering::Release);
                ep.out_enabled.store(false, Ordering::Release);
                if let Some(config) = st.ep_alloc_get(Direction::Out, index) {
                    unsafe { clear_out_slot(ep, config.max_packet_size as usize) };
                }
                // Wake the futures that wait on these endpoints, so that they report `Disabled`.
                // If the software does not wake them, they wait for data that cannot come.
                ep.in_waker.wake();
                ep.out_waker.wake();
            });
        }
    }
}

impl<'d, M> embassy_usb_driver::Bus for Bus<'d, M>
where
    M: RawMutex + Copy,
{
    async fn poll(&mut self) -> Event {
        poll_fn(move |cx| {
            if !self.inited {
                self.init_device();
                // If no vbus detection, just return a single PowerDetected event at startup.
                if !self.config.vbus_detection && !self.config.vbus_valid_override {
                    return Poll::Ready(Event::PowerDetected);
                }
            }

            let regs = self.instance.regs;
            let st = self.instance.state;
            st.bus_waker.register(cx.waker());

            let mut ints = regs.gintsts().read();

            if ints.srqint() {
                trace!("vbus detected");

                regs.gintsts().write(|w| w.set_srqint(true)); // clear
                self.restore_irqs();

                if self.config.vbus_detection || self.config.vbus_valid_override {
                    return Poll::Ready(Event::PowerDetected);
                }
            }

            if ints.otgint() {
                let otgints = regs.gotgint().read();
                regs.gotgint().write_value(otgints); // clear all
                self.restore_irqs();

                if otgints.sedet() {
                    trace!("vbus removed");
                    if self.config.vbus_detection || self.config.vbus_valid_override {
                        self.disable_all_endpoints();
                        return Poll::Ready(Event::PowerRemoved);
                    }
                }
            }

            if ints.usbrst() {
                trace!("reset");

                self.init_fifo();
                self.configure_endpoints();

                // Reset address
                st.mutex.lock(|| {
                    regs.dcfg().modify(|w| {
                        w.set_dad(0);
                    });
                });

                // A suspend from before the reset is no longer applicable, because the reset
                // signal ends the suspend state. If this bit stays set, the next poll reports a
                // suspend that did not occur. `embassy-usb` then waits for a resume and does not
                // answer SETUP packets. Thus the enumeration does not complete.
                regs.gintsts().write(|w| {
                    w.set_usbrst(true);
                    w.set_usbsusp(true);
                });
                // `ints` is a copy of the register from before this clear. The software must
                // also clear the bit in the copy. If it does not, the suspend condition below
                // uses the old value.
                ints.set_usbsusp(false);
                self.restore_irqs();
            }

            if ints.enumdne() {
                trace!("enumdne");

                let speed = regs.dsts().read().enumspd();
                let trdt = (self.instance.calculate_trdt_fn)(speed);
                trace!("  speed={} trdt={}", speed.to_bits(), trdt);
                regs.gusbcfg().modify(|w| w.set_trdt(trdt));

                // Clear a suspend that is no longer applicable here also. An earlier poll can
                // process the reset. The core can set USBSUSP again after that poll.
                regs.gintsts().write(|w| {
                    w.set_usbsusp(true);
                    w.set_enumdne(true);
                });
                self.restore_irqs();

                return Poll::Ready(Event::Reset);
            }

            if ints.usbsusp() {
                trace!("suspend");
                regs.gintsts().write(|w| w.set_usbsusp(true)); // clear
                self.restore_irqs();
                return Poll::Ready(Event::Suspend);
            }

            if ints.wkupint() {
                trace!("resume");
                regs.gintsts().write(|w| w.set_wkupint(true)); // clear
                self.restore_irqs();
                return Poll::Ready(Event::Resume);
            }

            Poll::Pending
        })
        .await
    }

    fn endpoint_set_stalled(&mut self, ep_addr: EndpointAddress, stalled: bool) {
        trace!("endpoint_set_stalled ep={:?} en={}", ep_addr, stalled);

        let regs = self.instance.regs;
        let st = self.instance.state;

        assert!(
            ep_addr.index() < st.endpoint_count(),
            "endpoint_set_stalled index {} out of range",
            ep_addr.index()
        );

        let index = ep_addr.index();
        let dir = ep_addr.direction();
        // The software must set the data toggle to DATA0 when it clears a halt (USB 2.0
        // §9.4.5). If it does not, the host and the device do not agree. The receiver then
        // ignores each subsequent packet, because the packet looks like a re-transmission.
        let reset_toggle = !stalled
            && st
                .ep_alloc_get(dir, index)
                .is_some_and(|ep| has_data_toggle(ep.ep_type));
        let in_tx_fifo = st.ep_alloc_get(Direction::In, index).map(|ep| ep.tx_fifo);

        match dir {
            Direction::Out => {
                st.mutex.lock(|| {
                    regs.doepctl(index).modify(|w| {
                        w.set_stall(stalled);
                        if reset_toggle {
                            w.set_sd0pid_sevnfrm(true);
                        }
                    });
                });

                st.ep_states[index].out_waker.wake();
            }
            Direction::In => {
                #[cfg(feature = "f411-ccid-tracking")]
                if stalled && index < 32 {


                    st.ep_states[index].f411.invalidate();
                }
                st.mutex.lock(|| {
                    // A stall of an endpoint with a transfer in progress needs the full stop
                    // sequence. If the software only sets STALL, EPENA stays set. The endpoint
                    // then does not operate again.
                    if stalled && regs.diepctl(index).read().epena() {
                        abort_in_endpoint(regs, index);
                        if let Some(tx_fifo) = in_tx_fifo {
                            flush_tx_fifo(regs, tx_fifo);
                        }
                    }

                    regs.diepctl(index).modify(|w| {
                        w.set_stall(stalled);
                        if reset_toggle {
                            w.set_sd0pid_sevnfrm(true);
                        }
                    });
                });

                st.ep_states[index].in_waker.wake();
            }
        }
    }

    fn endpoint_is_stalled(&mut self, ep_addr: EndpointAddress) -> bool {
        assert!(
            ep_addr.index() < self.instance.state.endpoint_count(),
            "endpoint_is_stalled index {} out of range",
            ep_addr.index()
        );

        let regs = self.instance.regs;
        match ep_addr.direction() {
            Direction::Out => regs.doepctl(ep_addr.index()).read().stall(),
            Direction::In => regs.diepctl(ep_addr.index()).read().stall(),
        }
    }

    fn endpoint_set_enabled(&mut self, ep_addr: EndpointAddress, enabled: bool) {
        trace!("endpoint_set_enabled ep={:?} en={}", ep_addr, enabled);

        assert!(
            ep_addr.index() < self.instance.state.endpoint_count(),
            "endpoint_set_enabled index {} out of range",
            ep_addr.index()
        );

        let regs = self.instance.regs;
        let st = self.instance.state;
        let reset_toggle = st
            .ep_alloc_get(ep_addr.direction(), ep_addr.index())
            .is_some_and(|ep| has_data_toggle(ep.ep_type));

        match ep_addr.direction() {
            Direction::Out => {
                // Cancel a transfer that is active. This step is not in the critical section
                // below, because the interrupt handler must run for the global OUT NAK to
                // become effective. Refer to [`abort_out_endpoint`].
                if !enabled && regs.doepctl(ep_addr.index()).read().epena()
                    && !abort_out_endpoint(regs, ep_addr.index())
                {
                    st.mutex.lock(|| {
                        let state = &st.ep_states[ep_addr.index()];
                        let capacity = st.ep_alloc_get(Direction::Out, ep_addr.index())
                            .map(|ep| ep.max_packet_size as usize);
                        unsafe { fail_closed_out(state, capacity) };
                    });
                    st.ep_states[ep_addr.index()].out_waker.wake();
                    return;
                }

                st.mutex.lock(|| {
                    regs.doepctl(ep_addr.index()).modify(|w| {
                        w.set_usbaep(enabled);
                        // A change of the configuration or of the alternate setting sets the
                        // data toggle of each related endpoint to DATA0 (USB 2.0 §9.1.1.5).
                        if enabled && reset_toggle {
                            w.set_sd0pid_sevnfrm(true);
                        }
                    });

                    if !enabled {
                        let state = &st.ep_states[ep_addr.index()];
                        state.out_enabled.store(false, Ordering::Release);
                        if let Some(ep) = st.ep_alloc_get(Direction::Out, ep_addr.index()) {
                            unsafe { clear_out_slot(state, ep.max_packet_size as usize) };
                        }
                    }

                    // When re-enabling a non-EP0 OUT endpoint, prime it to receive a packet.
                    // Without this, the endpoint stays idle after reconnect and silently drops data.
                    if enabled && ep_addr.index() != 0 {
                        if let Some(ep) = st.ep_alloc_get(Direction::Out, ep_addr.index()) {
                            regs.doeptsiz(ep_addr.index()).modify(|w| {
                                w.set_xfrsiz(ep.max_packet_size as _);
                                w.set_pktcnt(1);
                            });
                            regs.doepctl(ep_addr.index()).modify(|w| {
                                w.set_cnak(true);
                                w.set_epena(true);
                            });
                        }
                    }
                });

                st.ep_states[ep_addr.index()]
                    .out_enabled
                    .store(enabled, Ordering::Release);
                // Wake `Endpoint::wait_enabled()`
                st.ep_states[ep_addr.index()].out_waker.wake();
            }
            Direction::In => {
                #[cfg(feature = "f411-ccid-tracking")]
                if !enabled && ep_addr.index() < 32 {


                    st.ep_states[ep_addr.index()].f411.invalidate();
                }
                st.mutex.lock(|| {
                    // cancel transfer if active
                    if !enabled && regs.diepctl(ep_addr.index()).read().epena() {
                        abort_in_endpoint(regs, ep_addr.index());
                    }

                    regs.diepctl(ep_addr.index()).modify(|w| {
                        w.set_usbaep(enabled);
                        // Set NAK on enable so the endpoint NAKs IN tokens until the
                        // application queues a transfer. Clearing NAK prematurely causes
                        // the host to see unexpected empty packets.
                        if enabled {
                            w.set_snak(true);
                        }
                        // A change of the configuration or of the alternate setting sets the
                        // data toggle of each related endpoint to DATA0 (USB 2.0 §9.1.1.5).
                        if enabled && reset_toggle {
                            w.set_sd0pid_sevnfrm(true);
                        }
                    });

                    if let Some(ep) = st.ep_alloc_get(Direction::In, ep_addr.index()) {
                        flush_tx_fifo(regs, ep.tx_fifo);
                    }
                });

                st.ep_states[ep_addr.index()]
                    .in_enabled
                    .store(enabled, Ordering::Release);
                // Wake `Endpoint::wait_enabled()`
                st.ep_states[ep_addr.index()].in_waker.wake();
            }
        }
    }

    async fn enable(&mut self) {
        trace!("enable");
        self.init_device();
        // TODO: enable the peripheral once enable/disable semantics are cleared up in embassy-usb
    }

    async fn disable(&mut self) {
        trace!("disable");

        // TODO: disable the peripheral once enable/disable semantics are cleared up in embassy-usb
        self.deinit_device();
    }

    async fn remote_wakeup(&mut self) -> Result<(), Unsupported> {
        #[cfg(feature = "embassy-time")]
        {
            let r = self.instance.regs;

            // Re-enable PHY clock gated during suspend.
            // See RM0368 §22.8 "OTG low-power modes" (STPPCLK / GATEHCLK).
            r.pcgcctl().modify(|w| {
                w.set_stppclk(false);
                // GATEHCLK is only present on HS cores.
                if self.instance.phy_type.high_speed() {
                    w.set_gatehclk(false);
                }
            });

            // Assert resume K-state on D+/D-.
            // USB 2.0 spec §7.1.7.7: TDRSMUP requires 1–15 ms of resume signaling.
            r.dctl().modify(|w| w.set_rwusig(true));
            embassy_time::Timer::after_millis(10).await;
            r.dctl().modify(|w| w.set_rwusig(false));

            Ok(())
        }

        #[cfg(not(feature = "embassy-time"))]
        {
            Err(Unsupported)
        }
    }
}


trait Dir {

    fn dir() -> Direction;
}


pub enum In {}
impl Dir for In {
    fn dir() -> Direction {
        Direction::In
    }
}


pub enum Out {}
impl Dir for Out {
    fn dir() -> Direction {
        Direction::Out
    }
}


pub struct Endpoint<'d, D, M = CriticalSectionRawMutex>
where
    M: RawMutex + Copy,
{
    _phantom: PhantomData<D>,
    regs: Otg,
    info: EndpointInfo,
    state: &'d EpState,
    #[cfg(feature = "f411-ccid-tracking")]
    f411_ep_states: &'d [EpState],
    #[cfg(feature = "f411-ccid-tracking")]
    f411_cp_state: &'d ControlPipeSetupState,
    mutex: M,
}

impl<'d, M: RawMutex + Copy> Endpoint<'d, Out, M> {


    pub fn out_quarantine_handle(&self) -> AllocatedOutQuarantine<'d, M> {
        AllocatedOutQuarantine {
            state: self.state,
            capacity: self.info.max_packet_size as usize,
            mutex: self.mutex,
            regs: self.regs,
        }
    }
}


#[cfg(feature = "f411-ccid-tracking")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum F411WriteStatus {

    Invalid,

    Pending,

    XfrcObserved,
}


#[cfg(feature = "f411-ccid-tracking")]
pub struct F411TrackingHandle<'d> {
    state: &'d EpState,
    ep_states: &'d [EpState],
    cp_state: &'d ControlPipeSetupState,
    regs: Otg,
    index: usize,
}

#[cfg(feature = "f411-ccid-tracking")]
impl F411TrackingHandle<'_> {


    pub fn completed_and_idle(&self) -> bool {
        let ctl = self.regs.diepctl(self.index).read();
        let idle = self.state.in_enabled.load(Ordering::Acquire)
            && !self.regs.gintsts().read().usbrst()
            && !self.regs.diepint(self.index).read().xfrc()
            && !ctl.epena() && !ctl.stall();
        self.state.f411.completed_and_idle(idle)
    }

    pub fn acknowledge_reset(&self, last: u32) -> Option<u32> {
        let tracker = &self.state.f411;
        let idle = !self.regs.gintsts().read().usbrst()
            && !self.regs.diepint(self.index).read().xfrc()
            && !self.regs.diepctl(self.index).read().epena();
        tracker.acknowledge_reset(last, idle)
    }


    pub fn pending_bus_input(&self) -> bool {
        let status = self.regs.gintsts().read();
        status.rxflvl() || status.usbrst() || status.usbsusp() || status.otgint()
            || f411_buffered_input(self.cp_state, self.ep_states)
    }


    pub fn cancel(&self) {
        self.state.f411.invalidate();
    }


    pub fn token(&self) -> u32 {
        self.state.f411.active.load(Ordering::Acquire)
    }


    pub fn status(&self, token: u32) -> F411WriteStatus {
        let tracker = &self.state.f411;
        if token == 0 || !self.state.in_enabled.load(Ordering::Acquire)
            || tracker.poisoned.load(Ordering::Acquire)
            || tracker.active.load(Ordering::Acquire) != token
            || self.regs.gintsts().read().usbrst()
            || self.regs.diepctl(self.index).read().stall() {
            return F411WriteStatus::Invalid;
        }
        if tracker.complete.load(Ordering::Acquire) == token {
            F411WriteStatus::XfrcObserved
        } else {
            F411WriteStatus::Pending
        }
    }
}

#[cfg(feature = "f411-ccid-tracking")]
fn f411_buffered_input(cp: &ControlPipeSetupState, eps: &[EpState]) -> bool {
    cp.setup_ready.load(Ordering::Acquire)
        || eps.iter().any(|ep| ep.out_size.load(Ordering::Acquire) != EP_OUT_BUFFER_EMPTY)
}

#[cfg(feature = "f411-ccid-tracking")]
impl<'d, M: RawMutex + Copy> Endpoint<'d, In, M> {

    pub fn f411_tracking_handle(&self) -> F411TrackingHandle<'d> {
        F411TrackingHandle { state: self.state, ep_states: self.f411_ep_states, cp_state: self.f411_cp_state, regs: self.regs, index: self.info.addr.index() }
    }


    pub fn f411_cancel_tracking(&self) {
        self.state.f411.invalidate();
    }

    pub fn f411_write_token(&self) -> u32 {
        self.state.f411.active.load(Ordering::Acquire)
    }


    pub fn f411_write_status(&self, token: u32) -> F411WriteStatus {
        let tracker = &self.state.f411;
        if token == 0 || self.regs.gintsts().read().usbrst()
            || self.regs.diepctl(self.info.addr.index()).read().stall()
            || !self.state.in_enabled.load(Ordering::Acquire)
            || tracker.poisoned.load(Ordering::Acquire)
            || tracker.active.load(Ordering::Acquire) != token {
            return F411WriteStatus::Invalid;
        }
        if tracker.complete.load(Ordering::Acquire) == token {
            F411WriteStatus::XfrcObserved
        } else {
            F411WriteStatus::Pending
        }
    }
}




























































































































































































































































































































































































































impl<'d, M> embassy_usb_driver::Endpoint for Endpoint<'d, In, M>
where
    M: RawMutex + Copy,
{
    fn info(&self) -> &EndpointInfo {
        &self.info
    }

    async fn wait_enabled(&mut self) {
        poll_fn(|cx| {
            self.state.in_waker.register(cx.waker());

            if self.state.in_enabled.load(Ordering::Acquire) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

impl<'d, M> embassy_usb_driver::Endpoint for Endpoint<'d, Out, M>
where
    M: RawMutex + Copy,
{
    fn info(&self) -> &EndpointInfo {
        &self.info
    }

    async fn wait_enabled(&mut self) {
        poll_fn(|cx| {
            self.state.out_waker.register(cx.waker());

            if self.state.out_enabled.load(Ordering::Acquire)
                && !self.state.out_quarantined.load(Ordering::Acquire)
            {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

impl<'d, M> embassy_usb_driver::EndpointOut for Endpoint<'d, Out, M>
where
    M: RawMutex + Copy,
{
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, EndpointError> {
        trace!("read start len={}", buf.len());

        poll_fn(|cx| {
            let index = self.info.addr.index();
            self.state.out_waker.register(cx.waker());

            self.mutex.lock(|| {
                if !self.state.out_enabled.load(Ordering::Acquire)
                    || self.state.out_quarantined.load(Ordering::Acquire)
                {
                    trace!("read ep={:?} error disabled", self.info.addr);
                    return Poll::Ready(Err(EndpointError::Disabled));
                }
                let len = self.state.out_size.load(Ordering::Acquire);
                if len != EP_OUT_BUFFER_EMPTY {
                    trace!("read ep={:?} done len={}", self.info.addr, len);
                    let overflow = len as usize > buf.len();
                    if !overflow {
                        let data = unsafe { core::slice::from_raw_parts(*self.state.out_buffer.get(), len as usize) };
                        buf[..len as usize].copy_from_slice(data);
                    }
                    unsafe { clear_out_slot(self.state, self.info.max_packet_size as usize) };
                    // Receive 1 packet
                    self.regs.doeptsiz(index).modify(|w| {
                        w.set_xfrsiz(self.info.max_packet_size as _);
                        w.set_pktcnt(1);
                    });

                    if self.info.ep_type == EndpointType::Isochronous {
                        // Isochronous endpoints must set the correct even/odd frame bit to
                        // correspond with the next frame's number.
                        let frame_number = self.regs.dsts().read().fnsof();
                        let frame_is_odd = frame_number & 0x01 == 1;

                        self.regs.doepctl(index).modify(|r| {
                            if frame_is_odd {
                                r.set_sd0pid_sevnfrm(true);
                            } else {
                                r.set_soddfrm(true);
                            }
                        });
                    }

                    // Re-enable and clear NAK to receive more data. Newer DWC2
                    // cores (e.g. nRF54LM20A) clear EPENA after each transfer
                    // and NAK everything until it is set again.
                    self.regs.doepctl(index).modify(|w| {
                        w.set_epena(true);
                        w.set_cnak(true);
                    });
                    Poll::Ready(if overflow { Err(EndpointError::BufferOverflow) } else { Ok(len as usize) })
                } else {
                    Poll::Pending
                }
            })
        })
        .await
    }
}

impl<'d, M> embassy_usb_driver::EndpointIn for Endpoint<'d, In, M>
where
    M: RawMutex + Copy,
{
    async fn write(&mut self, buf: &[u8]) -> Result<(), EndpointError> {
        trace!("write ep={:?} data={:?}", self.info.addr, Bytes(buf));

        if buf.len() > self.info.max_packet_size as usize {
            return Err(EndpointError::BufferOverflow);
        }

        let index = self.info.addr.index();
        // configure_endpoints advances this epoch for every endpoint, including IN.
        let generation = self.state.out_generation.load(Ordering::Acquire);
        // Wait for previous transfer to complete and check if endpoint is disabled
        poll_fn(|cx| {
            self.state.in_waker.register(cx.waker());

            if !self.state.in_enabled.load(Ordering::Acquire) {
                trace!("write ep={:?} wait for prev: error disabled", self.info.addr);
                return Poll::Ready(Err(EndpointError::Disabled));
            }
            if generation == u32::MAX || self.state.out_generation.load(Ordering::Acquire) != generation {
                return Poll::Ready(Err(EndpointError::Disabled));
            }

            let diepctl = self.regs.diepctl(index).read();
            let dtxfsts = self.regs.dtxfsts(index).read();
            trace!(
                "write ep={:?}: diepctl {:08x} ftxfsts {:08x}",
                self.info.addr, diepctl.0, dtxfsts.0
            );
            #[cfg(feature = "f411-ccid-tracking")]
            let ready = f411_previous_write_ready(
                diepctl.epena(),
                self.regs.diepint(index).read().xfrc(),
                self.regs.gintsts().read().usbrst(),
            );
            #[cfg(not(feature = "f411-ccid-tracking"))]
            let ready = !diepctl.epena();
            if ready {
                trace!("write ep={:?} wait for prev: ready", self.info.addr);
                Poll::Ready(Ok(()))
            } else {
                trace!("write ep={:?} wait for prev: pending", self.info.addr);
                Poll::Pending
            }
        })
        .await?;

        if buf.len() > 0 {
            poll_fn(|cx| {
                self.state.in_waker.register(cx.waker());

                if !self.state.in_enabled.load(Ordering::Acquire)
                    || self.state.out_generation.load(Ordering::Acquire) != generation
                    || self.regs.gintsts().read().usbrst()
                {
                    return Poll::Ready(Err(EndpointError::Disabled));
                }

                let size_words = (buf.len() + 3) / 4;

                let fifo_space = self.regs.dtxfsts(index).read().ineptfsav() as usize;
                if size_words > fifo_space {
                    // Not enough space in fifo, enable tx fifo empty interrupt
                    let waiting = self.mutex.lock(|| {
                        if !self.state.in_enabled.load(Ordering::Acquire)
                            || self.state.out_generation.load(Ordering::Acquire) != generation
                            || self.regs.gintsts().read().usbrst()
                        {
                            return false;
                        }
                        self.regs.diepempmsk().modify(|w| {
                            w.set_ineptxfem(w.ineptxfem() | (1 << index));
                        });
                        true
                    });

                    if !waiting { return Poll::Ready(Err(EndpointError::Disabled)); }

                    trace!("tx fifo for ep={} full, waiting for txfe", index);

                    Poll::Pending
                } else {
                    trace!("write ep={:?} wait for fifo: ready", self.info.addr);
                    Poll::Ready(Ok(()))
                }
            })
            .await?
        }

        // ERRATA: Transmit data FIFO is corrupted when a write sequence to the FIFO is interrupted with
        // accesses to certain OTG_FS registers.
        //
        // Prevent the interrupt (which might poke FIFOs) from executing while copying data to FIFOs.
        let submitted = self.mutex.lock(|| {
            if generation == u32::MAX
                || self.state.out_generation.load(Ordering::Acquire) != generation
                || !self.state.in_enabled.load(Ordering::Acquire)
                || self.regs.gintsts().read().usbrst()
            {
                return false;
            }
            #[cfg(feature = "f411-ccid-tracking")]
            {
                let stale = self.regs.diepint(index).read().xfrc();
                if self.regs.gintsts().read().usbrst() {
                    self.state.f411.invalidate();
                    return false;
                }
                self.state.f411.arm(stale);
            }
            // Setup transfer size
            self.regs.dieptsiz(index).write(|w| {
                w.set_mcnt(1);
                w.set_pktcnt(1);
                w.set_xfrsiz(buf.len() as _);
            });

            if self.info.ep_type == EndpointType::Isochronous {
                // Isochronous endpoints must set the correct even/odd frame bit to
                // correspond with the next frame's number.
                let frame_number = self.regs.dsts().read().fnsof();
                let frame_is_odd = frame_number & 0x01 == 1;

                self.regs.diepctl(index).modify(|r| {
                    if frame_is_odd {
                        r.set_sd0pid_sevnfrm(true);
                    } else {
                        r.set_soddfrm_sd1pid(true);
                    }
                });
            }

            // Enable endpoint
            self.regs.diepctl(index).modify(|w| {
                w.set_cnak(true);
                w.set_epena(true);
            });

            // Write data to FIFO
            let fifo = self.regs.fifo(index);
            let mut chunks = buf.chunks_exact(4);
            for chunk in &mut chunks {
                let val = u32::from_ne_bytes(chunk.try_into().unwrap());
                fifo.write_value(regs::Fifo(val));
            }
            // Write any last chunk
            let rem = chunks.remainder();
            if !rem.is_empty() {
                let mut tmp = [0u8; 4];
                tmp[0..rem.len()].copy_from_slice(rem);
                let tmp = u32::from_ne_bytes(tmp);
                fifo.write_value(regs::Fifo(tmp));
            }
            true
        });

        if !submitted {
            return Err(EndpointError::Disabled);
        }

        trace!("write done ep={:?}", self.info.addr);

        Ok(())
    }
}


pub struct ControlPipe<'d, M = CriticalSectionRawMutex>
where
    M: RawMutex + Copy,
{
    max_packet_size: u16,
    regs: Otg,
    setup_state: &'d ControlPipeSetupState,
    ep_in: Endpoint<'d, In, M>,
    ep_out: Endpoint<'d, Out, M>,
    mutex: M,
}

impl<'d, M> embassy_usb_driver::ControlPipe for ControlPipe<'d, M>
where
    M: RawMutex + Copy,
{
    fn max_packet_size(&self) -> usize {
        usize::from(self.max_packet_size)
    }

    async fn setup(&mut self) -> [u8; 8] {
        poll_fn(|cx| {
            self.ep_out.state.out_waker.register(cx.waker());

            if self.setup_state.setup_ready.load(Ordering::Acquire) {
                let mut data = [0; 8];
                data[0..4].copy_from_slice(&self.setup_state.setup_data[0].load(Ordering::Relaxed).to_ne_bytes());
                data[4..8].copy_from_slice(&self.setup_state.setup_data[1].load(Ordering::Relaxed).to_ne_bytes());
                self.setup_state.setup_ready.store(false, Ordering::Release);

                // EP0 should not be controlled by `Bus` so this RMW does not need a critical section
                self.regs.doeptsiz(self.ep_out.info.addr.index()).modify(|w| {
                    w.set_rxdpid_stupcnt(3);
                });

                // Clear NAK to indicate we are ready to receive more data
                self.regs
                    .doepctl(self.ep_out.info.addr.index())
                    .modify(|w| w.set_cnak(true));

                trace!("SETUP received: {:?}", Bytes(&data));
                Poll::Ready(data)
            } else {
                trace!("SETUP waiting");
                Poll::Pending
            }
        })
        .await
    }

    async fn data_out(&mut self, buf: &mut [u8], _first: bool, _last: bool) -> Result<usize, EndpointError> {
        trace!("control: data_out");
        let len = self.ep_out.read(buf).await?;
        trace!("control: data_out read: {:?}", Bytes(&buf[..len]));
        Ok(len)
    }

    async fn data_in(&mut self, data: &[u8], _first: bool, last: bool) -> Result<(), EndpointError> {
        trace!("control: data_in write: {:?}", Bytes(data));
        self.ep_in.write(data).await?;

        // wait for status response from host after sending the last packet
        if last {
            trace!("control: data_in waiting for status");
            self.ep_out.read(&mut []).await?;
            trace!("control: complete");
        }

        Ok(())
    }

    async fn accept(&mut self) {
        trace!("control: accept");

        self.ep_in.write(&[]).await.ok();

        trace!("control: accept OK");
    }

    async fn reject(&mut self) {
        trace!("control: reject");

        // EP0 should not be controlled by `Bus` so this RMW does not need a critical section
        self.regs.diepctl(self.ep_in.info.addr.index()).modify(|w| {
            w.set_stall(true);
        });
        self.regs.doepctl(self.ep_out.info.addr.index()).modify(|w| {
            w.set_stall(true);
        });
    }

    async fn accept_set_address(&mut self, addr: u8) {
        trace!("setting addr: {}", addr);
        self.mutex.lock(|| {
            self.regs.dcfg().modify(|w| {
                w.set_dad(addr);
            });
        });

        // synopsys driver requires accept to be sent after changing address
        self.accept().await
    }
}


fn to_eptyp(ep_type: EndpointType) -> vals::Eptyp {
    match ep_type {
        EndpointType::Control => vals::Eptyp::CONTROL,
        EndpointType::Isochronous => vals::Eptyp::ISOCHRONOUS,
        EndpointType::Bulk => vals::Eptyp::BULK,
        EndpointType::Interrupt => vals::Eptyp::INTERRUPT,
    }
}


fn ep0_mpsiz(max_packet_size: u16) -> u16 {
    match max_packet_size {
        8 => 0b11,
        16 => 0b10,
        32 => 0b01,
        64 => 0b00,
        other => panic!("Unsupported EP0 size: {}", other),
    }
}


#[derive(Copy, Clone)]
pub struct OtgInstance<'d, M = CriticalSectionRawMutex>
where
    M: RawMutex + Copy,
{

    pub regs: Otg,

    pub state: State<'d, M>,

    pub fifo_depth_words: u16,

    pub phy_type: PhyType,

    pub extra_rx_fifo_words: u16,




    pub tx_fifo_count: u8,

    pub calculate_trdt_fn: fn(speed: vals::Dspd) -> u8,
}
