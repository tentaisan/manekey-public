
use crate::{Entropy, boot};
use core::cell::RefCell;
use core::{
    alloc::{GlobalAlloc, Layout},
    cell::Cell,
};
use critical_section::Mutex;
use manekey::transport::ble::{FIDO_CHARACTERISTIC_UUIDS_LE, FidoBleProfile};
#[cfg(not(feature = "pmp"))]
use manekey::{
    ctaphid::{channel::MAX_MESSAGE_SIZE, trusted::TrustedBackend},
    frontend::ingress::{IngressArbiter, IngressId, IngressKind},
    transport::ble::{BleFidoProtocol, BleKeepaliveRate, BlePackedNotificationEgress, command},
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(not(any(feature = "task", feature = "pmp")))]
const FRAGMENT: usize = 20;
#[cfg(feature = "task")]
const FRAGMENT: usize = crate::pmp_abi::BLE_FRAGMENT;
#[cfg(not(feature = "pmp"))]

const MAX_FRAGMENTS: usize = (MAX_MESSAGE_SIZE + 2).div_ceil(20 - 1);
#[cfg(not(feature = "pmp"))]
const INGRESS: IngressId = IngressId::new(IngressKind::Ble, 0);
#[cfg(not(feature = "pmp"))]
const CANCEL: [u8; 3] = [command::CANCEL, 0, 0];
#[cfg(not(feature = "pmp"))]
type Notifications =
    BlePackedNotificationEgress<{ MAX_MESSAGE_SIZE + MAX_FRAGMENTS + 2 }, MAX_FRAGMENTS, FRAGMENT>;

pub struct MeasuredHeap {
    heap: embedded_alloc::LlffHeap,
}
#[unsafe(no_mangle)]
static CH582_HEAP_PEAK_BYTES: Mutex<Cell<usize>> = Mutex::new(Cell::new(0));
#[unsafe(no_mangle)]
#[used]
static CH582_HEAP_FAILED_BYTES: Mutex<Cell<usize>> = Mutex::new(Cell::new(0));

impl MeasuredHeap {
    pub const fn new() -> Self {
        Self {
            heap: embedded_alloc::LlffHeap::empty(),
        }
    }
    pub unsafe fn init(&self, address: usize, size: usize) {
        unsafe { self.heap.init(address, size) };
    }
}

unsafe impl GlobalAlloc for MeasuredHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { self.heap.alloc(layout) };
        if !pointer.is_null() {
            let used = self.heap.used();
            critical_section::with(|cs| {
                let peak = CH582_HEAP_PEAK_BYTES.borrow(cs);
                peak.set(peak.get().max(used));
            });
        } else {
            critical_section::with(|cs| {
                let failed = CH582_HEAP_FAILED_BYTES.borrow(cs);
                failed.set(failed.get().max(layout.size()));


            });
        }
        pointer
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { self.heap.dealloc(pointer, layout) };
    }
}













const SEEDS: usize = 64;
struct SeedBuffer {
    words: [u32; SEEDS],
    next: usize,
}
static SEED_BUFFER: Mutex<RefCell<SeedBuffer>> = Mutex::new(RefCell::new(SeedBuffer {
    words: [0; SEEDS],
    #[cfg(not(feature = "pmp"))]
    next: SEEDS,
    #[cfg(feature = "pmp")]
    next: 0,
}));

#[unsafe(no_mangle)]
extern "C" fn manekey_ch582_ble_seed() -> u32 {
    critical_section::with(|cs| {
        let mut buffer = SEED_BUFFER.borrow(cs).borrow_mut();
        let index = buffer.next;
        if index == SEEDS {
            boot::stop_ble_interrupts();
            boot::stopped(b"CH582M BLE seed buffer exhausted\r\n");
        }
        let word = buffer.words[index];
        buffer.words[index].zeroize();
        buffer.next += 1;
        word
    })
}

unsafe extern "C" {
    fn manekey_ch582_ble_start(
        uuids: *const [u8; 16],
        service_uuid: *const u8,
        bit: u8,
        advert: *mut u8,
        advert_len: u16,
        scan: *mut u8,
        scan_len: u16,
    ) -> u8;
    fn manekey_ch582_ble_pump();
    fn manekey_ch582_ble_connected() -> u8;
    fn manekey_ch582_ble_pairing(enabled: u8) -> u8;
    fn manekey_ch582_ble_session() -> u32;
    #[cfg(any(feature = "task", feature = "pmp"))]
    fn manekey_ch582_ble_fragment_limit() -> u8;
    fn manekey_ch582_ble_take(out: *mut u8) -> u8;
    fn manekey_ch582_ble_take_cancel() -> u8;
    fn manekey_ch582_ble_notify(bytes: *const u8, len: u16) -> u8;
    fn manekey_ch582_ble_reject();
}

pub struct Link {
    #[cfg(not(feature = "pmp"))]
    protocol: BleFidoProtocol,
    #[cfg(not(feature = "pmp"))]
    notifications: Notifications,
    #[cfg(not(feature = "pmp"))]
    keepalive: BleKeepaliveRate,
    #[cfg(not(feature = "pmp"))]
    session: u32,
    #[cfg(not(feature = "pmp"))]
    last_poll: u64,
    last_pair_check: u64,
    pair_until: u64,
    button_since: Option<u64>,
    button_consumed: bool,
    enabled: bool,
}

impl Link {
    pub fn connected(&self) -> bool {
        self.enabled && unsafe { manekey_ch582_ble_connected() != 0 }
    }

    pub const fn new() -> Self {
        Self {
            #[cfg(not(feature = "pmp"))]
            protocol: BleFidoProtocol::new(FRAGMENT),
            #[cfg(not(feature = "pmp"))]
            notifications: Notifications::new(),
            #[cfg(not(feature = "pmp"))]
            keepalive: BleKeepaliveRate::new(),
            #[cfg(not(feature = "pmp"))]
            session: 0,
            #[cfg(not(feature = "pmp"))]
            last_poll: 0,
            last_pair_check: 0,
            pair_until: 0,
            button_since: None,
            button_consumed: true,
            enabled: false,
        }
    }

    #[inline(never)]
    pub fn start(&mut self, entropy: &'static Entropy) {
        const PROFILE: FidoBleProfile = FidoBleProfile {
            device_name: b"ManeKey CH582M",
            ..FidoBleProfile::manekey()
        };
        static SERVICE_UUID: [u8; 2] = PROFILE.service_uuid_le();
        let mut advert = [0; 31];
        let mut scan = [0; 31];
        let advert_len = PROFILE.encode_legacy_advertising_data(&mut advert).unwrap();
        let scan_len = PROFILE.encode_legacy_scan_response(&mut scan).unwrap();
        crate::ble_security::initialize(entropy);

        #[cfg(feature = "pmp")]
        critical_section::with(|cs| SEED_BUFFER.borrow(cs).borrow_mut().next = SEEDS);
        Self::refill(entropy);



        let status = unsafe {
            manekey_ch582_ble_start(
                FIDO_CHARACTERISTIC_UUIDS_LE.as_ptr(),
                SERVICE_UUID.as_ptr(),
                PROFILE.service_revision_bitfield(),
                advert.as_mut_ptr(),
                advert_len as u16,
                scan.as_mut_ptr(),
                scan_len as u16,
            )
        };
        self.enabled = status == 0;
        if self.enabled {
            boot::start_ble_interrupts();
            boot::uart(b"CH582M BLE ready\r\n");
        } else {
            boot::uart(b"CH582M BLE init failed ");
            boot::uart(&[b'0' + status, b'\r', b'\n']);
        }
    }

    #[cfg(feature = "pmp")]
    pub fn pump_radio(&mut self, entropy: &Entropy, fido_busy: bool) {
        if !self.enabled {
            return;
        }
        Self::refill(entropy);
        let now = boot::milliseconds();
        if now.saturating_sub(self.last_pair_check) >= 10 {
            self.last_pair_check = now;
            self.pairing(now, fido_busy);
        }

        unsafe { manekey_ch582_ble_pump() };
    }

    #[cfg(feature = "pmp")]
    pub const fn initialized(&self) -> bool {
        self.enabled
    }

    #[cfg(feature = "pmp")]
    pub fn packet_call(&mut self, operation: u32, generation: u32, packet: &mut [u8]) -> u32 {
        use crate::pmp_abi as abi;
        if !self.enabled {
            return 0;
        }
        let session = unsafe { manekey_ch582_ble_session() };
        match operation {
            abi::BLE_SESSION => session,
            abi::BLE_TX
                if session & 1 != 0 && abi::transmit_generation_matches(generation, session) =>
            {
                unsafe { manekey_ch582_ble_notify(packet.as_ptr(), packet.len() as u16) }.into()
            }
            _ if session & 1 == 0 || generation != session => 0,
            abi::BLE_FRAGMENT_LIMIT => unsafe { manekey_ch582_ble_fragment_limit() }.into(),
            abi::BLE_RX => unsafe { manekey_ch582_ble_take(packet.as_mut_ptr()) }.into(),
            abi::BLE_CANCEL => unsafe { manekey_ch582_ble_take_cancel() }.into(),
            abi::BLE_CLOSE => {
                unsafe { manekey_ch582_ble_reject() };
                0
            }
            _ => 0,
        }
    }

    #[inline(never)]
    fn refill(entropy: &Entropy) {
        let free = critical_section::with(|cs| SEED_BUFFER.borrow(cs).borrow().next);
        if free < SEEDS / 2 {
            return;
        }
        let mut bytes = Zeroizing::new([0; SEEDS * size_of::<u32>()]);
        if entropy.fill(&mut bytes[..free * size_of::<u32>()]).is_err() {
            boot::stopped(b"CH582M BLE seed generation failed\r\n");
        }
        critical_section::with(|cs| {
            let mut buffer = SEED_BUFFER.borrow(cs).borrow_mut();
            let next = buffer.next - free;
            for (i, word) in bytes[..free * size_of::<u32>()].chunks_exact(4).enumerate() {
                buffer.words[next + i] = u32::from_le_bytes(word.try_into().unwrap());
            }
            buffer.next = next;
        });
    }

    #[cfg(not(feature = "pmp"))]
    #[inline(never)]
    pub fn service(
        &mut self,
        arbiter: &mut IngressArbiter<impl TrustedBackend>,
        entropy: &Entropy,
    ) {
        if !self.enabled {
            return;
        }
        Self::refill(entropy);
        let now = boot::milliseconds();
        if now.saturating_sub(self.last_pair_check) >= 10 {
            self.last_pair_check = now;
            self.pairing(now, arbiter.is_busy());
        }


        unsafe { manekey_ch582_ble_pump() };
        let session = unsafe { manekey_ch582_ble_session() };
        if self.session != session {
            self.protocol
                .disconnect_with_backend(&mut arbiter.bind(INGRESS));
            self.notifications.clear();
            self.keepalive.reset();
            self.session = session;
        }
        if session & 1 == 0 {
            if arbiter.is_owned_by(INGRESS) {
                self.protocol
                    .settle_disconnected_backend(&mut arbiter.bind(INGRESS));
            }
            return;
        }

        if unsafe { manekey_ch582_ble_take_cancel() } != 0 {
            self.protocol
                .handle_complete_cancel(&CANCEL, &mut arbiter.bind(INGRESS));
        }
        let flushed = self.notifications.flush_one(|fragment| {
            self.keepalive.forward(now, fragment, |fragment| {
                match unsafe { manekey_ch582_ble_notify(fragment.as_ptr(), fragment.len() as u16) }
                {
                    0 => Ok(false),
                    1 => Ok(true),
                    _ => Err(()),
                }
            })
        });
        if flushed.is_err() {
            self.disconnect(arbiter);
            return;
        }
        let Some(sink) = self.notifications.sink() else {
            return;
        };
        let mut fragment = [0; FRAGMENT];
        let count = unsafe { manekey_ch582_ble_take(fragment.as_mut_ptr()) } as usize;
        let mut backend = arbiter.bind(INGRESS);
        #[cfg(feature = "task")]
        let notification_limit = usize::from(unsafe { manekey_ch582_ble_fragment_limit() });
        #[cfg(not(feature = "task"))]
        let notification_limit = FRAGMENT;
        let result = if count != 0 {
            self.protocol.handle_write_with_backend_limit::<FRAGMENT>(
                &fragment[..count],
                sink,
                &mut backend,
                notification_limit,
            )
        } else if now.saturating_sub(self.last_poll) >= BleKeepaliveRate::INTERVAL_MS {
            self.last_poll = now;
            self.protocol.poll_with_backend_limit::<FRAGMENT>(
                sink,
                &mut backend,
                notification_limit,
            )
        } else {
            return;
        };
        if result.is_err() {
            self.disconnect(arbiter);
        }
    }

    #[cfg(not(feature = "pmp"))]
    fn disconnect(&mut self, arbiter: &mut IngressArbiter<impl TrustedBackend>) {
        self.protocol
            .disconnect_with_backend(&mut arbiter.bind(INGRESS));
        self.notifications.clear();
        self.keepalive.reset();
        unsafe { manekey_ch582_ble_reject() };
    }

    fn pairing(&mut self, now: u64, fido_busy: bool) {
        if !boot::button_pressed() {
            self.button_since = None;
            self.button_consumed = false;
        } else if fido_busy {
            self.button_consumed = true;
        } else if !self.button_consumed {
            let since = *self.button_since.get_or_insert(now);
            if now.saturating_sub(since) >= 850 {
                self.pair_until = now.saturating_add(60_000);
                self.button_consumed = true;
            }
        }
        let pairable = now < self.pair_until && !fido_busy;
        if self.pair_until != 0 && unsafe { manekey_ch582_ble_pairing(u8::from(pairable)) } == 0 {
            self.pair_until = 0;
        }
    }
}
