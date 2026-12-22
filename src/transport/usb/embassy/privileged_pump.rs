


use core::{
    cell::RefCell,
    future::{Future, poll_fn},
    pin::Pin,
    sync::atomic::Ordering,
    task::{Context, Poll, Waker},
};
use embassy_futures::select::{Either, select};

#[cfg(feature = "privileged-usb-ccid")]
use crate::{
    security::trusted_status,
    transport::usb::embassy::{CcidUsbClass, CcidUsbState},
};
#[cfg(not(feature = "privileged-usb-ccid-only"))]
use embassy_usb::class::hid::{HidBootProtocol, HidReaderWriter, HidSubclass, State};
use embassy_usb::{Builder, Config, Handler};
use portable_atomic::AtomicU32;
use static_cell::StaticCell;
#[cfg(any(
    feature = "privileged-usb-ccid",
    feature = "privileged-usb-setup-experimental"
))]
use zeroize::Zeroize;


pub const HID_ENABLED: bool = !cfg!(feature = "privileged-usb-ccid-only");

#[derive(Default)]
struct Packets {
    rx: Option<[u8; 64]>,
    tx: Option<[u8; 64]>,
}
struct Slots(RefCell<Packets>);


unsafe impl Sync for Slots {}
static SLOTS: Slots = Slots(RefCell::new(Packets { rx: None, tx: None }));
static GENERATION: AtomicU32 = AtomicU32::new(0);
static LINK_GENERATION: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "privileged-usb-setup-experimental")]
static USB_CONFIGURED: portable_atomic::AtomicBool = portable_atomic::AtomicBool::new(false);
#[cfg(feature = "privileged-usb-setup-experimental")]
pub fn configured() -> bool {
    USB_CONFIGURED.load(Ordering::Relaxed)
}




#[cfg(feature = "privileged-usb-setup-experimental")]
pub struct SetupHooks {
    pub report: fn(u32, &mut [u8; 64]),
    pub reset: fn(),
    pub finish: fn(u32) -> bool,
}
#[cfg(feature = "privileged-usb-setup-experimental")]
static mut SETUP: Option<SetupHooks> = None;



#[cfg(feature = "privileged-usb-setup-experimental")]
static HID_TX_IN_FLIGHT: portable_atomic::AtomicBool = portable_atomic::AtomicBool::new(false);


#[cfg(feature = "privileged-usb-setup-experimental")]
pub fn begin_setup(hooks: SetupHooks) -> bool {
    critical_section::with(|_| unsafe {
        if (*core::ptr::addr_of!(PUMP)).is_some() || (*core::ptr::addr_of!(SETUP)).is_some() {
            return false;
        }
        SETUP = Some(hooks);
        true
    })
}


#[cfg(feature = "privileged-usb-setup-experimental")]
pub fn finish_setup(generation: u32) -> bool {
    critical_section::with(|_| unsafe {
        let Some(finish) = (*core::ptr::addr_of!(SETUP))
            .as_ref()
            .map(|hooks| hooks.finish)
        else {
            return false;
        };
        if !setup_outputs_idle()
            || GENERATION.load(Ordering::Relaxed) != generation
            || !finish(generation)
            || GENERATION.load(Ordering::Relaxed) != generation
        {
            return false;
        }
        let mut slots = SLOTS.0.borrow_mut();
        if let Some(report) = slots.rx.as_mut() {
            report.zeroize();
        }
        if let Some(report) = slots.tx.as_mut() {
            report.zeroize();
        }
        *slots = Packets::default();
        #[cfg(feature = "privileged-usb-ccid")]
        CCID.0.borrow_mut().clear();
        SETUP = None;
        true
    })
}



#[cfg(feature = "privileged-usb-setup-experimental")]
pub fn setup_outputs_idle() -> bool {
    critical_section::with(|_| {
        #[cfg(feature = "privileged-usb-ccid")]
        if CCID.0.borrow().tx_in_flight || CCID.0.borrow().tx_len.is_some() {
            return false;
        }
        !HID_TX_IN_FLIGHT.load(Ordering::Relaxed) && SLOTS.0.borrow().tx.is_none()
    })
}

#[cfg(feature = "privileged-usb-setup-experimental")]
fn setup_active() -> bool {
    unsafe { (*core::ptr::addr_of!(SETUP)).is_some() }
}
#[cfg(feature = "privileged-usb-setup-experimental")]
fn route_setup_report(report: &mut [u8; 64]) -> bool {
    let callback = unsafe {
        (*core::ptr::addr_of!(SETUP))
            .as_ref()
            .map(|hooks| hooks.report)
    };
    if let Some(callback) = callback {
        callback(GENERATION.load(Ordering::Relaxed), report);
        report.zeroize();
        true
    } else {
        false
    }
}
#[cfg(feature = "privileged-usb-setup-experimental")]
pub fn send_setup(generation: u32, mut report: [u8; 64]) -> bool {
    critical_section::with(|_| {
        if !setup_active() || GENERATION.load(Ordering::Relaxed) != generation {
            report.zeroize();
            return false;
        }
        let mut slots = SLOTS.0.borrow_mut();
        if slots.tx.is_some() {
            report.zeroize();
            return false;
        }
        slots.tx = Some(report);
        report.zeroize();
        true
    })
}

#[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
pub struct CcidTrackingHooks {
    pub received: fn(u32, &[u8]),
    pub queued: fn(),
    pub begin: fn(u32, &[u8]),
    pub written: fn(bool),
    pub abort: fn(u8, u8),
    pub reset: fn(),

    pub bus_reset: fn(),
}
#[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
static mut TRACKING: Option<CcidTrackingHooks> = None;
#[cfg(feature = "privileged-usb-ccid")]
struct CcidPackets {
    rx: [u8; CCID_PACKET_SIZE],
    tx: [u8; CCID_PACKET_SIZE],
    rx_len: Option<usize>,
    tx_len: Option<usize>,
    #[cfg(any(
        feature = "privileged-usb-ccid-tracking-experimental",
        feature = "privileged-usb-setup-experimental"
    ))]
    tx_in_flight: bool,
    abort: u32,
    #[cfg(feature = "privileged-ccid-owner-experimental")]
    epoch: u32,
    #[cfg(feature = "privileged-ccid-owner-experimental")]
    exhausted: bool,
}
#[cfg(feature = "privileged-usb-ccid")]
impl CcidPackets {
    fn clear(&mut self) {
        #[cfg(feature = "privileged-ccid-owner-experimental")]
        self.revoke_tx();
        self.rx.zeroize();
        self.tx.zeroize();
        self.rx_len = None;
        self.tx_len = None;
        self.abort = u32::MAX;
    }
    #[cfg(feature = "privileged-ccid-owner-experimental")]
    fn revoke_tx(&mut self) {
        if let Some(next) = self.epoch.checked_add(1) {
            self.epoch = next;
        } else {
            self.exhausted = true;
        }
    }

    fn take_rx<const N: usize>(
        &mut self,
    ) -> Option<crate::transport::boundary_link::CopyPacket<N>> {
        let len = self.rx_len?;
        let packet = crate::transport::boundary_link::CopyPacket::from_slice(&self.rx[..len])?;
        self.rx_len = None;
        self.rx.zeroize();
        Some(packet)
    }
}
#[cfg(feature = "privileged-usb-ccid")]
struct CcidSlots(RefCell<CcidPackets>);
#[cfg(feature = "privileged-usb-ccid")]

unsafe impl Sync for CcidSlots {}
#[cfg(feature = "privileged-usb-ccid")]
static CCID: CcidSlots = CcidSlots(RefCell::new(CcidPackets {
    rx: [0; CCID_PACKET_SIZE],
    tx: [0; CCID_PACKET_SIZE],
    rx_len: None,
    tx_len: None,
    #[cfg(any(
        feature = "privileged-usb-ccid-tracking-experimental",
        feature = "privileged-usb-setup-experimental"
    ))]
    tx_in_flight: false,
    abort: u32::MAX,
    #[cfg(feature = "privileged-ccid-owner-experimental")]
    epoch: 0,
    #[cfg(feature = "privileged-ccid-owner-experimental")]
    exhausted: false,
}));
fn disconnected() {
    disconnected_inner(false);
}
#[cfg(feature = "privileged-usb-ccid")]
fn ccid_read_failed(read_generation: u32) {
    if read_generation == generation() {
        disconnected();
    }
}
fn disconnected_inner(bus_reset: bool) {
    #[cfg(not(feature = "privileged-usb-ccid-tracking-experimental"))]
    let _ = bus_reset;
    #[cfg(feature = "privileged-usb-setup-experimental")]
    USB_CONFIGURED.store(false, Ordering::Relaxed);
    #[cfg(feature = "privileged-usb-setup-experimental")]
    unsafe {
        if let Some(reset) = (*core::ptr::addr_of!(SETUP))
            .as_ref()
            .map(|hooks| hooks.reset)
        {
            reset();
        }
    }
    #[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
    unsafe {
        if let Some(hooks) = &*core::ptr::addr_of!(TRACKING) {
            if bus_reset {
                (hooks.bus_reset)();
            } else {
                (hooks.reset)();
            }
        }
    }
    #[cfg(feature = "privileged-usb-setup-experimental")]
    {
        let mut slots = SLOTS.0.borrow_mut();
        if let Some(report) = slots.rx.as_mut() {
            report.zeroize();
        }
        if let Some(report) = slots.tx.as_mut() {
            report.zeroize();
        }
    }
    *SLOTS.0.borrow_mut() = Packets::default();
    GENERATION.fetch_add(1, Ordering::Relaxed);
    #[cfg(feature = "privileged-usb-ccid")]
    {
        CCID.0.borrow_mut().clear();
    }
}
struct Events;
impl Handler for Events {
    fn reset(&mut self) {
        LINK_GENERATION.fetch_add(1, Ordering::Relaxed);
        disconnected_inner(true);
    }
    fn enabled(&mut self, enabled: bool) {
        if !enabled {
            LINK_GENERATION.fetch_add(1, Ordering::Relaxed);
            disconnected();
        }
    }
    fn configured(&mut self, configured: bool) {
        #[cfg(feature = "privileged-usb-setup-experimental")]
        USB_CONFIGURED.store(configured, Ordering::Relaxed);
        if !configured {
            LINK_GENERATION.fetch_add(1, Ordering::Relaxed);
            disconnected();
        }
    }
}

fn link_changed() -> impl Future<Output = ()> {


    let epoch = LINK_GENERATION.load(Ordering::Relaxed);
    poll_fn(move |_| {
        if LINK_GENERATION.load(Ordering::Relaxed) == epoch {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
}


#[cfg(feature = "privileged-usb-compact-future-probe")]
const BOS_CAPACITY: usize = 16;
#[cfg(not(feature = "privileged-usb-compact-future-probe"))]
const BOS_CAPACITY: usize = 256;
struct Buffers {
    config: [u8; 256],
    bos: [u8; BOS_CAPACITY],
    control: [u8; 256],
    #[cfg(not(feature = "privileged-usb-ccid-only"))]
    state: State<'static>,
    events: Events,
    #[cfg(feature = "privileged-usb-ccid")]
    ccid: CcidUsbState<'static>,
}
static BUFFERS: StaticCell<Buffers> = StaticCell::new();
struct Pump {
    pointer: *mut (),
    poll: unsafe fn(*mut ()),
}
static mut PUMP: Option<Pump> = None;
#[repr(C, align(8))]
struct FutureStorage([core::mem::MaybeUninit<u8>; FUTURE_CAPACITY]);
#[cfg(all(
    not(feature = "privileged-usb-ccid-only"),
    not(feature = "privileged-usb-ccid-high-speed"),
    not(feature = "privileged-usb-compact-future-probe")
))]
const FUTURE_CAPACITY: usize = 4096;
#[cfg(feature = "privileged-usb-ccid-only")]
const FUTURE_CAPACITY: usize = 2048;
#[cfg(all(
    not(feature = "privileged-usb-ccid-only"),
    any(
        feature = "privileged-usb-compact-future-probe",
        feature = "privileged-usb-ccid-high-speed"
    )
))]
const FUTURE_CAPACITY: usize = 3072;
#[cfg(feature = "privileged-usb-compact-future-probe")]
#[unsafe(no_mangle)]
pub static MANEKEY_USB_COMPACT_FUTURE_LINK_ONLY: u8 = 1;
#[cfg(feature = "privileged-usb-ccid-high-speed")]
pub const CCID_PACKET_SIZE: usize = 512;
#[cfg(not(feature = "privileged-usb-ccid-high-speed"))]
pub const CCID_PACKET_SIZE: usize = 64;

pub type BulkPacket = crate::transport::boundary_link::CopyPacket<64>;
#[cfg(feature = "privileged-usb-ccid-high-speed")]
pub type HighSpeedBulkPacket = crate::transport::boundary_link::CopyPacket<512>;
#[cfg(feature = "privileged-usb-ccid-high-speed")]
static CCID_HIGH_SPEED: portable_atomic::AtomicBool = portable_atomic::AtomicBool::new(false);
static FUTURE: StaticCell<FutureStorage> = StaticCell::new();

fn device_config(product: &'static str, serial: &'static str) -> Config<'static> {
    let mut config = Config::new(0xcafe, 0x4011);
    config.manufacturer = Some("ManeKey");
    config.product = Some(product);
    config.serial_number = Some(serial);
    config.composite_with_iads = false;
    config
}

/// Single-use initialization; all users must share one critical-section domain.
pub fn start<D: embassy_usb::driver::Driver<'static> + 'static>(
    driver: D,
    product: &'static str,
    serial: &'static str,
) {
    start_inner(
        driver,
        device_config(product, serial),
        crate::frontend::ccid::CCID_RESPONSE_MAX as u32,
    );
}



#[cfg(feature = "privileged-usb-ccid")]
pub fn start_with_ccid_max<D: embassy_usb::driver::Driver<'static> + 'static>(
    driver: D,
    product: &'static str,
    serial: &'static str,
    ccid_max: u32,
) {
    assert!(ccid_max >= crate::frontend::ccid::CCID_HEADER_LEN as u32);
    start_inner(driver, device_config(product, serial), ccid_max);
}


#[cfg(feature = "privileged-usb-ccid-high-speed")]
pub fn start_high_speed<D: embassy_usb::driver::Driver<'static> + 'static>(
    driver: D,
    config: Config<'static>,
    ccid_max: u32,
) {
    assert!(ccid_max >= crate::frontend::ccid::CCID_HEADER_LEN as u32);
    CCID_HIGH_SPEED.store(true, Ordering::Relaxed);
    start_inner(driver, config, ccid_max);
}


#[cfg(feature = "privileged-usb-ccid")]
pub fn start_with_ccid_handler<D: embassy_usb::driver::Driver<'static> + 'static>(
    driver: D,
    product: &'static str,
    serial: &'static str,
    ccid_max: u32,
    handler: &'static mut dyn Handler,
) {
    assert!(ccid_max >= crate::frontend::ccid::CCID_HEADER_LEN as u32);
    #[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
    start_inner_tracked(
        driver,
        device_config(product, serial),
        ccid_max,
        None,
        Some(handler),
    );
    #[cfg(not(feature = "privileged-usb-ccid-tracking-experimental"))]
    start_inner_impl(
        driver,
        device_config(product, serial),
        ccid_max,
        Some(handler),
    );
}

#[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
pub fn start_with_ccid_tracking<D: embassy_usb::driver::Driver<'static> + 'static>(
    driver: D,
    product: &'static str,
    serial: &'static str,
    ccid_max: u32,
    setup: fn(&D::EndpointIn) -> CcidTrackingHooks,
) {
    assert!(ccid_max >= crate::frontend::ccid::CCID_HEADER_LEN as u32);
    start_inner_tracked(
        driver,
        device_config(product, serial),
        ccid_max,
        Some(setup),
        None,
    );
}

fn start_inner<D: embassy_usb::driver::Driver<'static> + 'static>(
    driver: D,
    config: Config<'static>,
    _ccid_max: u32,
) {
    #[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
    return start_inner_tracked(driver, config, _ccid_max, None, None);
    #[cfg(not(feature = "privileged-usb-ccid-tracking-experimental"))]
    start_inner_impl(driver, config, _ccid_max, None);
}

#[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
fn start_inner_tracked<D: embassy_usb::driver::Driver<'static> + 'static>(
    driver: D,
    config: Config<'static>,
    ccid_max: u32,
    setup: Option<fn(&D::EndpointIn) -> CcidTrackingHooks>,
    handler: Option<&'static mut dyn Handler>,
) {
    start_inner_impl(driver, config, ccid_max, handler, setup);
}

fn start_inner_impl<D: embassy_usb::driver::Driver<'static> + 'static>(
    driver: D,
    config: Config<'static>,
    _ccid_max: u32,
    handler: Option<&'static mut dyn Handler>,
    #[cfg(feature = "privileged-usb-ccid-tracking-experimental")] setup: Option<
        fn(&D::EndpointIn) -> CcidTrackingHooks,
    >,
) {
    #[cfg(feature = "privileged-usb-compact-future-probe")]
    core::hint::black_box(&MANEKEY_USB_COMPACT_FUTURE_LINK_ONLY);
    let buffers = BUFFERS.init_with(|| Buffers {
        config: [0; 256],
        bos: [0; BOS_CAPACITY],
        control: [0; 256],
        #[cfg(not(feature = "privileged-usb-ccid-only"))]
        state: State::new(),
        events: Events,
        #[cfg(feature = "privileged-usb-ccid")]
        ccid: CcidUsbState::new(),
    });
    let mut builder = Builder::new(
        driver,
        config,
        &mut buffers.config,
        &mut buffers.bos,
        &mut [],
        &mut buffers.control,
    );
    builder.handler(&mut buffers.events);
    if let Some(handler) = handler {
        builder.handler(handler);
    }
    #[cfg(not(feature = "privileged-usb-ccid-only"))]
    let mut hid = HidReaderWriter::<_, 64, 64>::new(
        &mut builder,
        &mut buffers.state,
        embassy_usb::class::hid::Config {
            hid_subclass: HidSubclass::No,
            hid_boot_protocol: HidBootProtocol::None,
            poll_ms: 5,
            max_packet_size: 64,
            request_handler: None,
            report_descriptor: crate::ctaphid::descriptor::REPORT_DESCRIPTOR,
        },
    );
    #[cfg(feature = "privileged-usb-ccid")]
    let mut ccid = CcidUsbClass::new(
        &mut builder,
        &mut buffers.ccid,
        ccid_packet_size() as u16,
        _ccid_max,
    );
    #[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
    if let Some(setup) = setup {
        unsafe {
            TRACKING = Some(setup(ccid.write_endpoint()));
        }
    }
    let mut device = builder.build();
    install(async move {
        #[cfg(not(feature = "privileged-usb-ccid-only"))]
        let packets = hid_packets(&mut hid);
        #[cfg(feature = "privileged-usb-ccid")]
        {
            let bulk = ccid_bulk(&mut ccid);
            #[cfg(not(feature = "privileged-usb-ccid-only"))]
            embassy_futures::join::join(device.run(), embassy_futures::join::join(packets, bulk))
                .await;
            #[cfg(feature = "privileged-usb-ccid-only")]
            embassy_futures::join::join(device.run(), bulk).await;
        }
        #[cfg(not(feature = "privileged-usb-ccid"))]
        embassy_futures::join::join(device.run(), packets).await;
    });
}

#[cfg(not(feature = "privileged-usb-ccid-only"))]
async fn hid_packets<'d, D: embassy_usb::driver::Driver<'d>>(
    hid: &mut HidReaderWriter<'d, D, 64, 64>,
) {
    let mut report = [0; 64];
    loop {
        hid.ready().await;
        let tx = SLOTS.0.borrow_mut().tx.take();
        if let Some(tx) = tx {
            #[cfg(feature = "privileged-usb-setup-experimental")]
            HID_TX_IN_FLIGHT.store(true, Ordering::Relaxed);
            let result = select(
                link_changed(),
                select(hid.write(&tx), embassy_time::Timer::after_millis(1000)),
            )
            .await;
            #[cfg(feature = "privileged-usb-setup-experimental")]
            HID_TX_IN_FLIGHT.store(false, Ordering::Relaxed);
            if matches!(
                result,
                Either::Second(Either::First(Err(_)) | Either::Second(()))
            ) {
                disconnected();
            }
            continue;
        }
        if SLOTS.0.borrow().rx.is_some() {
            poll_fn(|_| {
                if SLOTS.0.borrow().rx.is_none() || SLOTS.0.borrow().tx.is_some() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            continue;
        }
        let tx_ready = poll_fn(|_| {
            if SLOTS.0.borrow().tx.is_some() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        match select(link_changed(), select(hid.read(&mut report), tx_ready)).await {
            Either::Second(Either::First(Ok(64))) => {
                #[cfg(feature = "privileged-usb-setup-experimental")]
                if route_setup_report(&mut report) {
                    continue;
                }
                SLOTS.0.borrow_mut().rx = Some(report);
            }
            Either::Second(Either::First(Err(_))) => {
                disconnected();
                embassy_time::Timer::after_millis(5).await;
            }
            _ => {}
        }
    }
}

#[cfg(feature = "privileged-usb-ccid")]
async fn ccid_bulk<'d, D: embassy_usb::driver::Driver<'d>>(ccid: &mut CcidUsbClass<'d, D>) {
    let (mut reader, mut writer, control) = ccid.split();
    let rx = async {
        let mut request = [0; CCID_PACKET_SIZE];
        loop {
            poll_fn(|_| {
                if CCID.0.borrow().rx_len.is_none() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            reader.wait_enabled().await;
            let read_generation = generation();
            match select(link_changed(), reader.read_packet(&mut request)).await {
                Either::Second(Ok(len)) => {
                    #[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
                    unsafe {
                        if let Some(hooks) = &*core::ptr::addr_of!(TRACKING) {
                            (hooks.received)(generation(), &request[..len]);
                        }
                    }
                    let mut slots = CCID.0.borrow_mut();
                    slots.rx[..len].copy_from_slice(&request[..len]);
                    slots.rx_len = Some(len);
                    request.zeroize();
                }
                Either::Second(Err(_)) => {
                    request.zeroize();


                    ccid_read_failed(read_generation);
                    embassy_time::Timer::after_millis(5).await;
                }
                Either::First(()) => request.zeroize(),
            }
        }
    };
    let tx = async {
        let mut response = [0; CCID_PACKET_SIZE];
        loop {
            let len = poll_fn(|_| {
                let mut slots = CCID.0.borrow_mut();
                let Some(len) = slots.tx_len.take() else {
                    return Poll::Pending;
                };
                #[cfg(any(
                    feature = "privileged-usb-ccid-tracking-experimental",
                    feature = "privileged-usb-setup-experimental"
                ))]
                {
                    slots.tx_in_flight = true;
                }
                response[..len].copy_from_slice(&slots.tx[..len]);
                slots.tx.zeroize();
                Poll::Ready(len)
            })
            .await;
            #[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
            unsafe {
                if let Some(hooks) = &*core::ptr::addr_of!(TRACKING) {
                    (hooks.begin)(generation(), &response[..len]);
                }
            }
            let (sent, cancelled) = {
                #[cfg(feature = "privileged-ccid-owner-experimental")]
                let epoch = CCID.0.borrow().epoch;
                #[cfg(feature = "privileged-ccid-owner-experimental")]
                let revoked = poll_fn(|_| {
                    let slots = CCID.0.borrow();
                    if slots.exhausted || slots.epoch != epoch {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                });
                #[cfg(not(feature = "privileged-ccid-owner-experimental"))]
                let revoked = link_changed();
                match select(
                    revoked,
                    select(
                        writer.write_packet(&response[..len]),
                        embassy_time::Timer::after_millis(1000),
                    ),
                )
                .await
                {
                    Either::First(()) => (false, true),
                    Either::Second(Either::First(Ok(()))) => (true, false),
                    _ => (false, false),
                }
            };
            #[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
            unsafe {
                if let Some(hooks) = &*core::ptr::addr_of!(TRACKING) {
                    (hooks.written)(sent);
                }
            }
            #[cfg(any(
                feature = "privileged-usb-ccid-tracking-experimental",
                feature = "privileged-usb-setup-experimental"
            ))]
            {
                CCID.0.borrow_mut().tx_in_flight = false;
            }
            response.zeroize();
            if cancelled {
                continue;
            }
            if !sent {
                disconnected();
            }
        }
    };
    let events = poll_fn(|_| {
        if let Some((slot, sequence)) = control.take_abort() {
            #[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
            unsafe {
                if let Some(hooks) = &*core::ptr::addr_of!(TRACKING) {
                    (hooks.abort)(slot, sequence);
                }
            }
            let mut slots = CCID.0.borrow_mut();
            #[cfg(feature = "privileged-ccid-owner-experimental")]
            slots.revoke_tx();
            slots.abort = u32::from(slot) | (u32::from(sequence) << 8);
            slots.tx.zeroize();
            slots.tx_len = None;
        }
        Poll::<()>::Pending
    });
    embassy_futures::join::join(events, embassy_futures::join::join(rx, tx)).await;
}
fn install<F: Future + 'static>(future: F) {
    unsafe fn poll<F: Future>(ptr: *mut ()) {
        let mut cx = Context::from_waker(Waker::noop());
        let _ = unsafe { Pin::new_unchecked(&mut *ptr.cast::<F>()) }.poll(&mut cx);
    }
    const {
        assert!(core::mem::size_of::<F>() <= FUTURE_CAPACITY);
        assert!(core::mem::align_of::<F>() <= 8);
    }
    let storage = FUTURE.init(FutureStorage(
        [core::mem::MaybeUninit::uninit(); FUTURE_CAPACITY],
    ));
    let ptr = storage.0.as_mut_ptr().cast::<F>();

    unsafe {
        ptr.write(future);
        critical_section::with(|_| {
            PUMP = Some(Pump {
                pointer: ptr.cast(),
                poll: poll::<F>,
            });
        });
    }
}

/// Advances pending USB I/O; call regularly.
pub fn pump() {
    critical_section::with(|_| unsafe {
        if let Some(pump) = &*core::ptr::addr_of!(PUMP) {
            (pump.poll)(pump.pointer);
        }
    });
}
pub fn receive() -> Option<[u8; 64]> {
    critical_section::with(|_| {
        #[cfg(feature = "privileged-usb-setup-experimental")]
        if setup_active() {
            return None;
        }
        SLOTS.0.borrow_mut().rx.take()
    })
}

#[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
pub fn fido_input_pending() -> bool {
    critical_section::with(|_| {
        if SLOTS.0.borrow().rx.is_some() {
            return true;
        }
        let ccid = CCID.0.borrow();
        ccid.rx_len.is_some() || ccid.abort != u32::MAX
    })
}
/// Queues a report; true does not confirm peer delivery.
pub fn send(report: [u8; 64]) -> bool {
    critical_section::with(|_| {
        #[cfg(feature = "privileged-usb-setup-experimental")]
        if setup_active() {
            return false;
        }
        let mut slots = SLOTS.0.borrow_mut();
        if slots.tx.is_some() {
            false
        } else {
            slots.tx = Some(report);
            true
        }
    })
}
pub fn generation() -> u32 {
    GENERATION.load(Ordering::Relaxed)
}
#[cfg(feature = "privileged-usb-ccid")]
pub fn receive_ccid() -> Option<BulkPacket> {
    receive_ccid_packet::<64>()
}

#[cfg(feature = "privileged-usb-ccid-high-speed")]
pub fn receive_ccid_high_speed() -> Option<HighSpeedBulkPacket> {
    receive_ccid_packet::<512>()
}

#[cfg(feature = "privileged-usb-ccid")]
fn receive_ccid_packet<const N: usize>() -> Option<crate::transport::boundary_link::CopyPacket<N>> {
    critical_section::with(|_| {
        #[cfg(feature = "privileged-usb-setup-experimental")]
        if setup_active() {
            return None;
        }
        if N == ccid_packet_size() {
            CCID.0.borrow_mut().take_rx()
        } else {
            None
        }
    })
}

#[cfg(feature = "privileged-usb-ccid")]
fn ccid_packet_size() -> usize {
    #[cfg(feature = "privileged-usb-ccid-high-speed")]
    if CCID_HIGH_SPEED.load(Ordering::Relaxed) {
        return 512;
    }
    64
}
#[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
pub fn ccid_input_pending() -> bool {
    critical_section::with(|_| CCID.0.borrow().rx_len.is_some())
}


#[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
pub fn ccid_output_idle() -> bool {
    critical_section::with(|_| {
        let slots = CCID.0.borrow();
        slots.tx_len.is_none() && !slots.tx_in_flight
    })
}


#[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
pub fn ccid_when_output_idle(action: impl FnOnce()) -> bool {
    critical_section::with(|_| {
        if !ccid_output_idle() {
            return false;
        }
        action();
        true
    })
}
#[cfg(feature = "privileged-usb-ccid")]
/// Queues a packet; OK does not confirm peer delivery.
pub fn send_ccid(packet: BulkPacket) -> u32 {
    send_ccid_packet(packet)
}

#[cfg(feature = "privileged-usb-ccid-high-speed")]
pub fn send_ccid_high_speed(packet: HighSpeedBulkPacket) -> u32 {
    send_ccid_packet(packet)
}

#[cfg(feature = "privileged-usb-ccid")]
fn send_ccid_packet<const N: usize>(packet: crate::transport::boundary_link::CopyPacket<N>) -> u32 {
    critical_section::with(|_| {
        #[cfg(feature = "privileged-usb-setup-experimental")]
        if setup_active() {
            return trusted_status::BUSY;
        }
        if N != ccid_packet_size() {
            return trusted_status::INVALID_REQUEST;
        }
        let Some(bytes) = packet.bytes() else {
            return trusted_status::INVALID_REQUEST;
        };
        let mut slots = CCID.0.borrow_mut();
        #[cfg(feature = "privileged-ccid-owner-experimental")]
        if slots.exhausted {
            return trusted_status::INVALID_REQUEST;
        }
        if slots.tx_len.is_some() {
            return trusted_status::BUSY;
        }
        #[cfg(feature = "privileged-usb-ccid-tracking-experimental")]
        unsafe {
            if let Some(hooks) = &*core::ptr::addr_of!(TRACKING) {
                (hooks.queued)();
            }
        }
        slots.tx[..bytes.len()].copy_from_slice(bytes);
        slots.tx_len = Some(bytes.len());
        trusted_status::OK
    })
}
#[cfg(feature = "privileged-usb-ccid")]
pub fn take_abort() -> u32 {
    critical_section::with(|_| {
        #[cfg(feature = "privileged-usb-setup-experimental")]
        if setup_active() {
            return u32::MAX;
        }
        let mut slots = CCID.0.borrow_mut();
        core::mem::replace(&mut slots.abort, u32::MAX)
    })
}


#[cfg(feature = "privileged-usb-ccid")]
pub fn abort_pending() -> bool {
    critical_section::with(|_| CCID.0.borrow().abort != u32::MAX)
}
