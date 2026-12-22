
#![no_std]
#![no_main]

#[cfg(feature = "ble-event-pump-core")]
extern crate alloc;

#[cfg(feature = "ble-event-pump-core")]
macro_rules! trial_flash {
    ($pump:ident) => {
        manekey_nrf52832::sync_sd_flash::TrialFlash::new($pump)
    };
}
#[cfg(not(feature = "ble-event-pump-core"))]
macro_rules! trial_flash {
    ($pump:ident) => {
        manekey_nrf52832::sync_sd_flash::TrialFlash
    };
}



#[cfg(all(
    feature = "ble-sync-flash-probe",
    not(feature = "ble-qualification-window")
))]
compile_error!("Synchronous Flash probe requires the bounded qualification window");




#[cfg(all(feature = "ble-single-event-pump-probe", feature = "ble-uart-3ap-probe"))]
compile_error!("standalone and 3AP BLE media layouts cannot be combined");
#[cfg(all(feature = "ble-piv-only-card-probe", feature = "ble-openpgp-only-card-probe"))]
compile_error!("select one card application for the single-AP link probe");







use core::{
    cell::RefCell,
    future::poll_fn,
    sync::atomic::{AtomicU8, Ordering},
    task::Poll,
};
use cortex_m_rt::entry;




use embassy_futures::join::join;
use embassy_futures::{block_on, select::select};
use heapless::{String, Vec};
use manekey::{
    ctaphid::{
        entropy::{EntropyError, EntropySource, HmacDrbgEntropy},
        key_store::FlashPrivateKeyStore,
        pin_uv_auth::UnconfiguredPinUvAuth,
        storage::{Storage, StubStorage},
        trusted::{TRUSTED_RESPONSE_MAX, TrustedDispatcher},
        user_verification::UnavailableUserVerification,
    },
    transport::ble::{
        ArbitratedBle, BleNotificationEgress, FIDO_SERVICE_REVISION, FIDO2_SERVICE_REVISION_BIT,
        FidoBleProfile, command,
    },
};
mod board {
    pub use manekey_nrf52832::board::{initialize, read};
    pub fn write(uart: &nrf52832_pac::UART0, bytes: &[u8]) {
        #[cfg(not(feature = "ble-uart-fido-probe"))]
        manekey_nrf52832::board::write(uart, bytes);
        #[cfg(feature = "ble-uart-fido-probe")]
        let _ = (uart, bytes);
    }
}
use nrf_softdevice::{
    Softdevice,
    ble::{
        self, Address, AddressType, Connection, SecurityMode, gatt_server, peripheral,
        security::SecurityHandler,
    },
    raw,
};
use static_cell::StaticCell;


































#[cfg(all(feature = "ble-uart-3ap-probe", not(any()                                )))]
#[global_allocator]
static CARD_ALLOCATOR: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
#[cfg(all(feature = "ble-event-pump-core", not(feature = "ble-uart-3ap-probe")))]
#[global_allocator]
static SINGLE_ALLOCATOR: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
#[cfg(all(feature = "ble-event-pump-core", not(feature = "ble-uart-3ap-probe")))]
static mut SINGLE_HEAP: [u8; 2048] = [0; 2048];


























































#[cfg(feature = "ble-uart-3ap-probe")]
const CARD_HEAP_SIZE: usize = if cfg!(any(
    any()                                 ,
    feature = "ble-piv-only-physical-candidate"
)) {
    12 * 1024
} else if cfg!(any(
    any()                                     ,
    feature = "ble-openpgp-only-physical-candidate"
)) {
    14 * 1024
} else {
    16 * 1024
};
#[cfg(feature = "ble-uart-3ap-probe")]
static mut CARD_HEAP: [u8; CARD_HEAP_SIZE] = [0; CARD_HEAP_SIZE];






















#[cfg(not(feature = "ble-physical-up-probe"))]
use manekey::presence::VirtualUserPresence;

#[cfg(feature = "ble-physical-up-probe")]
type Presence = manekey_nrf52832::presence::Physical;
#[cfg(not(feature = "ble-physical-up-probe"))]
type Presence = VirtualUserPresence;




const PACKET: usize = 20;
const FRAGMENTS: usize = 1 + TRUSTED_RESPONSE_MAX
    .saturating_sub(PACKET - 3)
    .div_ceil(PACKET - 1);
#[cfg(not(feature = "ble-persistent-fido-probe"))]
type Backend = TrustedDispatcher<
    StubStorage,
    Presence,
    UnavailableUserVerification,
    UnconfiguredPinUvAuth,
    FlashPrivateKeyStore,
    HmacDrbgEntropy<SdEntropy>,
>;
#[cfg(feature = "ble-persistent-fido-probe")]
type Backend = TrustedDispatcher<
    manekey_nrf52832::managed::RecordsFor<manekey_nrf52832::sync_sd_flash::TrialFlash>,
    Presence,
    UnavailableUserVerification,
    manekey_nrf52832::managed::PinFor<manekey_nrf52832::sync_sd_flash::TrialFlash>,
    manekey_nrf52832::managed::KeysFor<manekey_nrf52832::sync_sd_flash::TrialFlash>,
    HmacDrbgEntropy<SdEntropy>,
>;
struct SdEntropy(&'static Softdevice);
impl EntropySource for SdEntropy {
    fn fill_entropy(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        let _enabled_owner = self.0;
        for chunk in out.chunks_mut(32) {
            let mut ready = false;
            for _ in 0..100_000 {

                let status = unsafe {
                    raw::sd_rand_application_vector_get(chunk.as_mut_ptr(), chunk.len() as u8)
                };
                if status == raw::NRF_SUCCESS {
                    ready = true;
                    break;
                }
                if status != raw::NRF_ERROR_SOC_RAND_NOT_ENOUGH_VALUES {
                    return Err(EntropyError::Unavailable);
                }
                cortex_m::asm::nop();
            }
            if !ready {
                return Err(EntropyError::Unavailable);
            }
        }
        Ok(())
    }
}
struct Security;
static SECURITY_STATE: AtomicU8 = AtomicU8::new(0);
#[cfg(feature = "ble-volatile-bond-probe")]
static VOLATILE_BOND: critical_section::Mutex<
    RefCell<
        Option<(
            nrf_softdevice::ble::MasterId,
            nrf_softdevice::ble::EncryptionInfo,
        )>,
    >,
> = critical_section::Mutex::new(RefCell::new(None));
#[cfg(all(
    feature = "ble-persistent-bond-probe",
    not(any()                                  )
))]
static PENDING_BOND: critical_section::Mutex<RefCell<Option<[u8; 64]>>> =
    critical_section::Mutex::new(RefCell::new(None));
impl SecurityHandler for Security {
    #[cfg(feature = "ble-volatile-bond-probe")]
    fn can_bond(&self, _conn: &Connection) -> bool {
        true
    }

    #[cfg(feature = "ble-volatile-bond-probe")]
    fn on_bonded(
        &self,
        _conn: &Connection,
        id: nrf_softdevice::ble::MasterId,
        key: nrf_softdevice::ble::EncryptionInfo,
        _peer: nrf_softdevice::ble::IdentityKey,
    ) {
        critical_section::with(|cs| {
            *VOLATILE_BOND.borrow_ref_mut(cs) = Some((id, key));
            #[cfg(all(
                feature = "ble-persistent-bond-probe",
                not(any()                                  )
            ))]
            {
                use manekey_nrf52832::bond_record::{StoredBleBondRecord, encode};
                *PENDING_BOND.borrow_ref_mut(cs) = Some(encode(StoredBleBondRecord {
                    master_id_ediv: id.ediv,
                    master_id_rand: id.rand,
                    ltk: key.ltk,
                    ltk_flags: key.flags,
                    peer_addr_flags: _peer.addr.flags,
                    peer_addr: _peer.addr.bytes,
                    peer_irk: _peer.as_raw().id_info.irk,
                }));
            }
        });
    }

    #[cfg(feature = "ble-volatile-bond-probe")]
    fn get_key(
        &self,
        _conn: &Connection,
        id: nrf_softdevice::ble::MasterId,
    ) -> Option<nrf_softdevice::ble::EncryptionInfo> {
        critical_section::with(|cs| {
            VOLATILE_BOND
                .borrow_ref(cs)
                .as_ref()
                .filter(|(stored, _)| *stored == id)
                .map(|(_, key)| *key)
        })
    }
    fn on_security_update(&self, _conn: &Connection, mode: SecurityMode) {
        let encrypted = matches!(
            mode,
            SecurityMode::JustWorks | SecurityMode::Mitm | SecurityMode::LescMitm
        );
        SECURITY_STATE.store(if encrypted { 2 } else { 1 }, Ordering::Relaxed);
    }
}
static SECURITY: Security = Security;

#[cfg(all(
    feature = "ble-persistent-bond-probe",
    not(feature = "ble-3ap-media-probe")
))]
const TRIAL_BOND_PAGE: u32 = 0x6a000;
#[cfg(all(
    feature = "ble-3ap-media-probe",
    not(any()                                  )
))]
const TRIAL_BOND_PAGE: u32 = 0x63000;

#[cfg(all(
    feature = "ble-persistent-bond-probe",
    not(any()                                  ),
    not(feature = "ble-bond-journal-probe"),
    not(feature = "ble-single-journal-probe")
))]
fn load_trial_bond(
    #[cfg(feature = "ble-event-pump-core")]
    pump: &'static manekey_nrf52832::ble_event_pump::BleEventPump,
) -> Result<(), ()> {
    use manekey_nrf52832::bond_record::decode;
    use manekey_platform_support::object_media::Flash;
    use zeroize::Zeroize;
    let mut bytes = [0xff; 64];
    if trial_flash!(pump)
        .read(TRIAL_BOND_PAGE, &mut bytes)
        .is_err()
    {
        bytes.zeroize();
        return Err(());
    }
    let result = if bytes.iter().all(|byte| *byte == 0xff) {
        Ok(())
    } else if let Some(mut record) = decode(&bytes) {
        let id = nrf_softdevice::ble::MasterId {
            ediv: record.master_id_ediv,
            rand: record.master_id_rand,
        };
        let key = nrf_softdevice::ble::EncryptionInfo {
            ltk: record.ltk,
            flags: record.ltk_flags,
        };
        critical_section::with(|cs| *VOLATILE_BOND.borrow_ref_mut(cs) = Some((id, key)));
        record.ltk.zeroize();
        record.peer_irk.zeroize();
        Ok(())
    } else {
        Err(())
    };
    bytes.zeroize();
    result
}

#[cfg(all(
    feature = "ble-persistent-bond-probe",
    not(any()                                  ),
    not(feature = "ble-bond-journal-probe"),
    not(feature = "ble-single-journal-probe")
))]
fn persist_trial_bond(
    #[cfg(feature = "ble-event-pump-core")]
    pump: &'static manekey_nrf52832::ble_event_pump::BleEventPump,
) -> Result<(), ()> {
    use manekey_platform_support::object_media::Flash;
    use zeroize::Zeroize;
    let Some(mut bytes) = critical_section::with(|cs| PENDING_BOND.borrow_ref_mut(cs).take())
    else {
        return Ok(());
    };
    let result = trial_flash!(pump)
        .replace_padded::<4096>(TRIAL_BOND_PAGE, &bytes)
        .map_err(|_| ());
    bytes.zeroize();
    result
}

#[cfg(any(feature = "ble-bond-journal-probe", feature = "ble-single-journal-probe"))]
fn trial_bond_journal(
    #[cfg(feature = "ble-event-pump-core")]
    pump: &'static manekey_nrf52832::ble_event_pump::BleEventPump,
) -> Result<
    manekey_nrf52832::bond_journal::BondJournal<
        manekey_platform_support::object_media::paired_banks::PairedBanks<
            manekey_nrf52832::sync_sd_flash::TrialFlash,
        >,
    >,
    (),
> {
    use manekey_nrf52832::bond_record::BLE_BOND_JOURNAL_PAGE_LEN;
    use manekey_platform_support::object_media::paired_banks::PairedBanks;
    let banks =
        PairedBanks::new::<BLE_BOND_JOURNAL_PAGE_LEN>(trial_flash!(pump), [0x62000, 0x63000], 4096)
            .map_err(|_| ())?;
    manekey_nrf52832::bond_journal::BondJournal::open(banks).map_err(|_| ())
}

#[cfg(any(feature = "ble-bond-journal-probe", feature = "ble-single-journal-probe"))]
fn load_trial_bond(
    #[cfg(feature = "ble-event-pump-core")]
    pump: &'static manekey_nrf52832::ble_event_pump::BleEventPump,
) -> Result<(), ()> {
    use zeroize::Zeroize;
    let Some(mut record) = trial_bond_journal(
        #[cfg(feature = "ble-event-pump-core")]
        pump,
    )?
    .load()
    .map_err(|_| ())?
    else {
        return Ok(());
    };
    let id = nrf_softdevice::ble::MasterId {
        ediv: record.master_id_ediv,
        rand: record.master_id_rand,
    };
    let key = nrf_softdevice::ble::EncryptionInfo {
        ltk: record.ltk,
        flags: record.ltk_flags,
    };
    critical_section::with(|cs| *VOLATILE_BOND.borrow_ref_mut(cs) = Some((id, key)));
    record.ltk.zeroize();
    record.peer_irk.zeroize();
    Ok(())
}

#[cfg(any(feature = "ble-bond-journal-probe", feature = "ble-single-journal-probe"))]
fn persist_trial_bond(
    #[cfg(feature = "ble-event-pump-core")]
    pump: &'static manekey_nrf52832::ble_event_pump::BleEventPump,
) -> Result<(), ()> {
    use manekey_nrf52832::bond_record::decode;
    use zeroize::Zeroize;
    let Some(mut bytes) = critical_section::with(|cs| PENDING_BOND.borrow_ref_mut(cs).take())
    else {
        return Ok(());
    };
    let result = match decode(&bytes) {
        Some(mut record) => {
            let result = trial_bond_journal(
                #[cfg(feature = "ble-event-pump-core")]
                pump,
            )
            .and_then(|mut journal| journal.store(record).map_err(|_| ()));
            record.ltk.zeroize();
            record.peer_irk.zeroize();
            result
        }
        None => Err(()),
    };
    bytes.zeroize();
    result
}

#[nrf_softdevice::gatt_server]
struct Server {
    fido: Service,
}
#[nrf_softdevice::gatt_service(uuid = "fffd")]
struct Service {
    #[characteristic(
        uuid = "f1d0fff1-deaa-ecee-b42f-c9ba7ed623bb",
        write,
        write_without_response,
        security = "JustWorks"
    )]
    control_point: Vec<u8, PACKET>,
    #[characteristic(
        uuid = "f1d0fff2-deaa-ecee-b42f-c9ba7ed623bb",
        notify,
        security = "JustWorks"
    )]
    status: Vec<u8, PACKET>,
    #[characteristic(
        uuid = "f1d0fff3-deaa-ecee-b42f-c9ba7ed623bb",
        read,
        security = "JustWorks"
    )]
    control_point_length: u16,
    #[characteristic(
        uuid = "f1d0fff4-deaa-ecee-b42f-c9ba7ed623bb",
        read,
        write,
        security = "JustWorks"
    )]
    service_revision_bitfield: u8,
    #[characteristic(uuid = "2a28", read, security = "JustWorks")]
    service_revision: String<8>,
}
struct State {
    fido: ArbitratedBle,
    arbiter: &'static mut manekey::frontend::ingress::IngressArbiter<ArbiterBackend>,
    tx: BleNotificationEgress<FRAGMENTS, PACKET>,
    settling_disconnect: bool,
    keepalive_rate: manekey_nrf52832::ble_keepalive::KeepaliveRate,
}
#[cfg(not(feature = "ble-uart-3ap-probe"))]
type ArbiterBackend = Backend;
#[cfg(feature = "ble-uart-3ap-probe")]
type ArbiterBackend = manekey::frontend::ingress::external_apdu::FidoGate<'static, Backend>;
#[cfg(feature = "ble-uart-3ap-probe")]
static CARD_RESERVED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static STATE: StaticCell<RefCell<State>> = StaticCell::new();
struct LinkState {
    incoming: heapless::Deque<(u32, Vec<u8, PACKET>), 8>,
    gate: manekey_nrf52832::ble_callback_gate::CallbackGate,
}
static LINK: critical_section::Mutex<RefCell<LinkState>> =
    critical_section::Mutex::new(RefCell::new(LinkState {
        incoming: heapless::Deque::new(),
        gate: manekey_nrf52832::ble_callback_gate::CallbackGate::new(),
    }));
#[unsafe(no_mangle)]
static HY0020_BLE_QUEUE_OVERFLOW: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);
#[unsafe(no_mangle)]
static HY0020_BLE_QUEUE_RECEIVED: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);
#[unsafe(no_mangle)]
static HY0020_BLE_QUEUE_PROCESSED: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);
#[unsafe(no_mangle)]
static HY0020_BLE_REJECT_NOT_SUBSCRIBED: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);
#[unsafe(no_mangle)]
static HY0020_BLE_REJECT_NOT_ENCRYPTED: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);
#[unsafe(no_mangle)]
static HY0020_BLE_PUMP_ERROR: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[unsafe(no_mangle)]
static HY0020_BLE_SERVE_EXIT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static ARBITER: StaticCell<manekey::frontend::ingress::IngressArbiter<ArbiterBackend>> =
    StaticCell::new();
static SERVER: StaticCell<Server> = StaticCell::new();

#[cfg(any(
    any()                                ,
    feature = "ble-sync-flash-probe"
))]
static CONNECTED_FLASH_REQUEST: AtomicU8 = AtomicU8::new(0);




































#[cfg(any(
    any()                                ,
    feature = "ble-sync-flash-probe"
))]
async fn wait_flash_request() -> bool {
    let started = now_ms();
    poll_fn(|cx| {
        if CONNECTED_FLASH_REQUEST.load(Ordering::Relaxed) != 0 {
            return Poll::Ready(true);
        }
        if now_ms().wrapping_sub(started) >= 30_000 {
            return Poll::Ready(false);
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}












#[cfg(feature = "ble-sync-flash-probe")]
async fn connected_sync_flash_probe(
    uart: &nrf52832_pac::UART0,
    #[cfg(feature = "ble-event-pump-core")]
    pump: &'static manekey_nrf52832::ble_event_pump::BleEventPump,
) {
    use manekey_platform_support::object_media::Flash;
    const PAGE: u32 = 0x6a000;
    const PATTERN: [u8; 512] = [0xa5; 512];
    if !wait_flash_request().await {
        board::write(uart, b"HY0020 SYNC FLASH not requested\r\n");
        return;
    }
    board::write(uart, b"HY0020 SYNC FLASH begin\r\n");
    let flash = trial_flash!(pump);
    let mut readback = [0u8; 16];
    for offset in (0..4096).step_by(16) {
        if flash.read(PAGE + offset, &mut readback).is_err() || readback != [0xff; 16] {
            board::write(uart, b"HY0020 SYNC FLASH not blank\r\n");
            return;
        }
    }
    if flash.program(PAGE, &PATTERN).is_err() {
        board::write(uart, b"HY0020 SYNC FLASH failed\r\n");
        return;
    }
    for offset in (0..512).step_by(16) {
        if flash.read(PAGE + offset, &mut readback).is_err() || readback != [0xa5; 16] {
            board::write(uart, b"HY0020 SYNC FLASH read failed\r\n");
            return;
        }
    }
    if flash.erase(PAGE, PAGE + 4096).is_err() {
        board::write(uart, b"HY0020 SYNC FLASH failed\r\n");
        return;
    }
    for offset in (0..4096).step_by(16) {
        if flash.read(PAGE + offset, &mut readback).is_err() || readback != [0xff; 16] {
            board::write(uart, b"HY0020 SYNC FLASH erase failed\r\n");
            return;
        }
    }
    board::write(uart, b"HY0020 SYNC FLASH ok\r\n");
}

fn now_ms() -> u64 {
    manekey_nrf52832::clock::ble_now_ms()
}

fn now_ticks() -> u32 {
    let timer = unsafe { &*nrf52832_pac::TIMER2::ptr() };
    timer.tasks_capture[0].write(|w| unsafe { w.bits(1) });
    timer.cc[0].read().bits()
}

fn encrypted(conn: &Connection) -> bool {
    matches!(
        conn.security_mode(),
        SecurityMode::JustWorks | SecurityMode::Mitm | SecurityMode::LescMitm
    )
}

async fn wait_for_stop(uart: &nrf52832_pac::UART0) {





    const QUALIFICATION_MS: u64 = 90_000;
    let command = b"STOP HY0020\n";
    let mut matched = 0;
    let started = now_ms();
    poll_fn(|cx| {
        #[cfg(not(feature = "ble-uart-fido-probe"))]
        if let Some(byte) = board::read(uart) {
            if byte == command[matched] {
                matched += 1;
                if matched == command.len() {
                    return Poll::Ready(());
                }
            } else {
                matched = usize::from(byte == command[0]);
            }
        }
        if cfg!(feature = "ble-qualification-window")
            && !cfg!(any()                               )
            && !cfg!(feature = "ble-unbounded-physical-candidate")
            && !cfg!(feature = "ble-single-unbounded-physical-candidate")
            && !cfg!(feature = "ble-piv-only-physical-candidate")
            && !cfg!(feature = "ble-openpgp-only-physical-candidate")
            && now_ms().wrapping_sub(started) >= QUALIFICATION_MS
        {


            return Poll::Ready(());
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}






#[cfg(feature = "ble-uart-fido-probe")]
struct UartIo<'a>(&'a nrf52832_pac::UART0);
#[cfg(feature = "ble-uart-fido-probe")]
impl manekey::frontend::chunk_serial::SerialIo for UartIo<'_> {
    fn now_ms(&mut self) -> u64 {
        now_ms()
    }
    fn read(&mut self) -> Option<u8> {
        manekey_nrf52832::internal_uart::read()
    }
    fn write(&mut self, bytes: &[u8]) -> bool {
        manekey_nrf52832::board::write(self.0, bytes);
        true
    }
}

#[cfg(feature = "ble-uart-fido-probe")]
async fn uart_fido_task(
    sd: &'static Softdevice,
    state: &RefCell<State>,
    uart: &nrf52832_pac::UART0,
    #[cfg(feature = "ble-uart-3ap-probe")] owner: &'static mut CardOwner,
) {
    use manekey::frontend::{
        chunk_serial::ChunkSerial, chunk_usb_link::ChunkUsbLink, fido_apdu::FidoApduFrontend,
    };
    static HID_RX: StaticCell<[u8; 1024]> = StaticCell::new();
    static HID_TX: StaticCell<[u8; 1024]> = StaticCell::new();
    static CCID_RX: StaticCell<[u8; 1040]> = StaticCell::new();
    static CCID_TX: StaticCell<[u8; 1040]> = StaticCell::new();
    #[cfg(not(feature = "ble-uart-3ap-probe"))]
    let router = FidoApduFrontend::new_ccid(0);
    #[cfg(all(feature = "ble-uart-3ap-probe", not(any(feature = "ble-piv-only-card-probe", feature = "ble-openpgp-only-card-probe"))))]
    let router = {
        use manekey::frontend::{
            apdu::BorrowedApdu, ingress::external_apdu::ccid_three_app_router,
        };
        ccid_three_app_router::<_, 1026>(BorrowedApdu(owner))
    };
    #[cfg(any(feature = "ble-piv-only-card-probe", feature = "ble-openpgp-only-card-probe"))]
    let router = {
        use manekey::frontend::{
            apdu::BorrowedApdu,
            ingress::external_apdu::{ccid_fido_card_router, ExternalApdu, ExternalCardApps},
        };
        #[cfg(feature = "ble-piv-only-card-probe")]
        let apps = ExternalCardApps::Piv;
        #[cfg(feature = "ble-openpgp-only-card-probe")]
        let apps = ExternalCardApps::OpenPgp;
        ccid_fido_card_router(ExternalApdu::<_, 1026>::new(BorrowedApdu(owner)), apps)
    };
    let link = ChunkUsbLink::new(
        HID_RX.init_with(|| [0; 1024]),
        HID_TX.init_with(|| [0; 1024]),
        0,
        CCID_RX.init_with(|| [0; 1040]),
        CCID_TX.init_with(|| [0; 1040]),
        router,
    );
    let mut serial = ChunkSerial::new(link);
    let mut io = UartIo(uart);
    poll_fn(|cx| {
        let mut state = state.borrow_mut();
        if manekey_nrf52832::internal_uart::take_overflow() {
            serial.lost(state.arbiter, now_ms());
        }
        serial.step(state.arbiter, &mut io);
        cx.waker().wake_by_ref();
        Poll::<()>::Pending
    })
    .await;
}

#[cfg(all(feature = "ble-uart-3ap-probe", not(any(feature = "ble-piv-only-card-probe", feature = "ble-openpgp-only-card-probe"))))]
type CardOwner = manekey_nrf52832::composite::Owner<
    HmacDrbgEntropy<SdEntropy>,
    CardClock,
    manekey_nrf52832::sync_sd_flash::TrialFlash,
>;

#[cfg(feature = "ble-piv-only-card-probe")]
type CardOwner = manekey_nrf52832::composite::PivOnlyOwner<manekey_nrf52832::sync_sd_flash::TrialFlash, HmacDrbgEntropy<SdEntropy>, CardClock>;
#[cfg(feature = "ble-openpgp-only-card-probe")]
type CardOwner = manekey_nrf52832::composite::OpenPgpOnlyOwner<manekey_nrf52832::sync_sd_flash::TrialFlash, HmacDrbgEntropy<SdEntropy>>;

#[cfg(all(feature = "ble-uart-3ap-probe", not(any(feature = "ble-piv-only-card-probe", feature = "ble-openpgp-only-card-probe"))))]
#[inline(never)]
fn initialize_card_owner(
    sd: &'static Softdevice,
    #[cfg(feature = "ble-event-pump-core")]
    pump: &'static manekey_nrf52832::ble_event_pump::BleEventPump,
) -> &'static mut CardOwner {
    use core::mem::MaybeUninit;
    static OWNER: StaticCell<MaybeUninit<CardOwner>> = StaticCell::new();
    let first = HmacDrbgEntropy::new(SdEntropy(sd)).expect("card entropy");
    let second = HmacDrbgEntropy::new(SdEntropy(sd)).expect("card entropy");
    manekey_nrf52832::composite::open_existing_in_place_with_flash(
        OWNER.init(MaybeUninit::uninit()),
        trial_flash!(pump),
        first,
        second,
        CardClock,
    )
    .expect("trial card media")
}

#[cfg(any(feature = "ble-piv-only-card-probe", feature = "ble-openpgp-only-card-probe"))]
#[inline(never)]
fn initialize_card_owner(
    sd: &'static Softdevice,
    pump: &'static manekey_nrf52832::ble_event_pump::BleEventPump,
) -> &'static mut CardOwner {
    use core::mem::MaybeUninit;
    static OWNER: StaticCell<MaybeUninit<CardOwner>> = StaticCell::new();
    let entropy = HmacDrbgEntropy::new(SdEntropy(sd)).expect("card entropy");
    #[cfg(feature = "ble-piv-only-card-probe")]
    let owner = manekey_nrf52832::composite::open_piv_only_owner_in_place(OWNER.init(MaybeUninit::uninit()), trial_flash!(pump), entropy, CardClock);
    #[cfg(feature = "ble-openpgp-only-card-probe")]
    let owner = manekey_nrf52832::composite::open_openpgp_only_owner_in_place(OWNER.init(MaybeUninit::uninit()), trial_flash!(pump), entropy);
    owner.expect("trial single card media")
}

#[cfg(feature = "ble-uart-3ap-probe")]
struct CardClock;
#[cfg(feature = "ble-uart-3ap-probe")]
impl manekey::authorization::AuthorizationClock for CardClock {
    fn now_ms(&self) -> u64 {
        now_ms()
    }
}

fn progress(
    conn: &Connection,
    server: &Server,
    state: &mut State,
    generation: Option<u32>,
) -> Result<(), ()> {
    let Some(generation) = generation else {
        return Ok(());
    };
    if let Some(sink) = state.tx.sink() {
        state
            .fido
            .poll::<PACKET, _>(
                &mut state.keepalive_rate.sink(sink, now_ticks()),
                state.arbiter,
            )
            .map_err(|_| ())?;
    }
    let current = encrypted(conn)
        && critical_section::with(|cs| LINK.borrow_ref(cs).gate.accepts_generation(generation));
    if !current {
        state.tx.clear();
        state.fido.disconnect(state.arbiter);
        state.settling_disconnect = true;
        return Ok(());
    }
    state.tx.flush(|fragment| {
        if !encrypted(conn)
            || !critical_section::with(|cs| LINK.borrow_ref(cs).gate.accepts_generation(generation))
        {
            return Err(());
        }
        let data = Vec::<u8, PACKET>::from_slice(fragment).map_err(|_| ())?;
        match server.fido.status_notify(conn, &data) {
            Ok(()) => Ok(true),
            Err(gatt_server::NotifyValueError::Raw(nrf_softdevice::RawError::Resources)) => {
                Ok(false)
            }
            Err(_) => Err(()),
        }
    })?;
    Ok(())
}

async fn serve(
    sd: &'static Softdevice,
    server: &'static Server,
    state: &'static RefCell<State>,
    uart: &nrf52832_pac::UART0,
    #[cfg(feature = "ble-event-pump-core")]
    pump: &'static manekey_nrf52832::ble_event_pump::BleEventPump,
) {
    let profile = FidoBleProfile {
        #[cfg(not(feature = "ble-persistent-bond-probe"))]
        address: [0x32, 0x28, 0x52, 0x00, 0x02, 0xC2],
        #[cfg(all(
            feature = "ble-persistent-bond-probe",
            not(any()                                  )
        ))]
        address: [0x33, 0x28, 0x52, 0x00, 0x02, 0xC2],


        device_name: b"ManeKey HY0020",
    };
    ble::set_address(
        sd,
        &Address::new(AddressType::RandomStatic, profile.address),
    );
    let mut adv = [0; 31];
    let mut scan = [0; 31];
    let adv_len = profile.encode_legacy_advertising_data(&mut adv).unwrap();
    let scan_len = profile.encode_legacy_scan_response(&mut scan).unwrap();


    loop {
        #[cfg(any(feature = "ble-two-state-probe", feature = "ble-single-two-state-probe"))]
        if ble::rejected_connection_faulted() {
            core::future::pending::<()>().await;
        }
        let advertisement = peripheral::ConnectableAdvertisement::ScannableUndirected {
            adv_data: &adv[..adv_len],
            scan_data: &scan[..scan_len],
        };
        let result =
            peripheral::advertise_pairable(sd, advertisement, &Default::default(), &SECURITY).await;
        #[cfg(any(feature = "ble-two-state-probe", feature = "ble-single-two-state-probe"))]
        if ble::rejected_connection_faulted() {


            core::future::pending::<()>().await;
        }





        let Ok(conn) = result else {
            embassy_futures::yield_now().await;
            continue;
        };






        board::write(uart, b"HY0020 BLE connected\r\n");
        let events = gatt_server::run(&conn, server, |event| {
            let is_encrypted = encrypted(&conn);
            critical_section::with(|cs| {
                let mut link = LINK.borrow_ref_mut(cs);
                let LinkState { incoming, gate } = &mut *link;
                match event {
                    ServerEvent::Fido(ServiceEvent::StatusCccdWrite { notifications }) => {
                        if gate.subscription(notifications) {
                            incoming.clear();
                        }
                    }
                    ServerEvent::Fido(ServiceEvent::ControlPointWrite(data))
                        if gate.accepts(is_encrypted) =>
                    {




                        HY0020_BLE_QUEUE_RECEIVED.fetch_add(1, Ordering::Relaxed);
                        #[cfg(any(
                            any()                                ,
                            feature = "ble-sync-flash-probe"
                        ))]
                        CONNECTED_FLASH_REQUEST.store(1, Ordering::Relaxed);
                        let cancel = &data[..] == [command::CANCEL, 0, 0];
                        let item = (gate.generation(), data);
                        let queued = if cancel {
                            incoming.push_front(item)
                        } else {
                            incoming.push_back(item)
                        };
                        if queued.is_err() {
                            HY0020_BLE_QUEUE_OVERFLOW.fetch_add(1, Ordering::Relaxed);
                            gate.overflow();
                            incoming.clear();
                        }
                    }
                    ServerEvent::Fido(ServiceEvent::ControlPointWrite(_)) => {
                        if !gate.subscribed() {
                            HY0020_BLE_REJECT_NOT_SUBSCRIBED.fetch_add(1, Ordering::Relaxed);
                        }
                        if !is_encrypted {
                            HY0020_BLE_REJECT_NOT_ENCRYPTED.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    _ => {}
                }
            });
        });
        let mut last = now_ms();
        let service_pump = poll_fn(|cx| {
            match SECURITY_STATE.swap(0, Ordering::Relaxed) {
                1 => board::write(uart, b"HY0020 BLE not encrypted\r\n"),
                2 => board::write(uart, b"HY0020 BLE encrypted\r\n"),
                _ => {}
            }
            let now = now_ms();
            let close_connection;
            {
                let mut state = state.borrow_mut();
                let (disconnect, close) =
                    critical_section::with(|cs| LINK.borrow_ref_mut(cs).gate.take_actions());
                close_connection = close;
                if disconnect {
                    state.tx.clear();
                    let State { fido, arbiter, .. } = &mut *state;
                    fido.disconnect(*arbiter);
                    state.settling_disconnect = true;
                }
                if state.settling_disconnect {
                    let State { fido, arbiter, .. } = &mut *state;
                    let settled = fido.settle(*arbiter);
                    state.settling_disconnect = !settled;
                }
                let data = if !close_connection && !state.settling_disconnect {
                    let tx_empty = state.tx.is_empty();
                    critical_section::with(|cs| {
                        let mut link = LINK.borrow_ref_mut(cs);
                        let can_process = tx_empty
                            || link
                                .incoming
                                .front()
                                .is_some_and(|(_, data)| &data[..] == [command::CANCEL, 0, 0]);
                        if can_process {
                            link.incoming.pop_front()
                        } else {
                            None
                        }
                    })
                } else {
                    None
                };
                if let Some((generation, data)) = data {
                    let current = encrypted(&conn)
                        && critical_section::with(|cs| {
                            LINK.borrow_ref(cs).gate.accepts_generation(generation)
                        });
                    if !current {
                        state.tx.clear();
                        let State { fido, arbiter, .. } = &mut *state;
                        fido.disconnect(*arbiter);
                        state.settling_disconnect = true;
                    } else {
                        HY0020_BLE_QUEUE_PROCESSED.fetch_add(1, Ordering::Relaxed);
                        let State {
                            fido, arbiter, tx, ..
                        } = &mut *state;
                        if let Some(sink) = tx.sink() {
                            if fido.write::<PACKET, _>(&data, sink, *arbiter).is_err() {
                                fido.disconnect(*arbiter);
                                tx.clear();
                            }
                        } else if &data[..] == [command::CANCEL, 0, 0] {
                            fido.disconnect(*arbiter);
                            tx.clear();
                        }
                        let current = encrypted(&conn)
                            && critical_section::with(|cs| {
                                LINK.borrow_ref(cs).gate.accepts_generation(generation)
                            });
                        if !current {
                            state.tx.clear();
                            let State { fido, arbiter, .. } = &mut *state;
                            fido.disconnect(*arbiter);
                            state.settling_disconnect = true;
                        }
                    }
                }
            }
            if close_connection {
                let _ = conn.disconnect();
            }
            if now.wrapping_sub(last) >= 20 {
                last = now;
                let is_encrypted = encrypted(&conn);
                let generation = critical_section::with(|cs| {
                    let link = LINK.borrow_ref(cs);
                    link.gate
                        .accepts(is_encrypted)
                        .then(|| link.gate.generation())
                });
                let mut state = state.borrow_mut();
                if !state.settling_disconnect
                    && progress(&conn, server, &mut state, generation).is_err()
                {
                    HY0020_BLE_PUMP_ERROR.fetch_add(1, Ordering::Relaxed);
                    return Poll::Ready(());
                }
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        });
        let _ = select(events, service_pump).await;
        HY0020_BLE_SERVE_EXIT.fetch_add(1, Ordering::Relaxed);
        let _ = conn.disconnect();
        poll_fn(|cx| {
            if conn.handle().is_none() {
                return Poll::Ready(());
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await;
        let mut state = state.borrow_mut();
        let State { fido, arbiter, .. } = &mut *state;
        fido.disconnect(*arbiter);
        while !fido.settle(*arbiter) {}
        state.tx.clear();
        state.settling_disconnect = false;
        state.keepalive_rate.reset();
        drop(state);
        critical_section::with(|cs| {
            let mut link = LINK.borrow_ref_mut(cs);
            link.incoming.clear();
            link.gate.reset();
        });
        #[cfg(all(
            feature = "ble-persistent-bond-probe",
            not(any()                                  )
        ))]
        if persist_trial_bond(
            #[cfg(feature = "ble-event-pump-core")]
            pump,
        )
        .is_err()
        {
            board::write(uart, b"HY0020 trial bond persist failed\r\n");
            return;
        }
    }
}

#[entry]
fn main() -> ! {
























    #[cfg(all(feature = "ble-event-pump-core", not(feature = "ble-uart-3ap-probe")))]
    unsafe {
        SINGLE_ALLOCATOR.init((&raw mut SINGLE_HEAP).cast::<u8>() as usize, 2048)
    };
    #[cfg(feature = "ble-uart-3ap-probe")]
    unsafe {
        CARD_ALLOCATOR.init((&raw mut CARD_HEAP).cast::<u8>() as usize, CARD_HEAP_SIZE)
    };





















    let p = board::initialize();
    #[cfg(feature = "ble-uart-fido-probe")]
    manekey_nrf52832::internal_uart::start();
    #[cfg(all(
        not(any()                      ),
        not(feature = "ble-sync-flash-probe")
    ))]
    board::write(
        &p.UART0,
        b"HY0020 experimental encrypted BLE RAM FIDO; no media writes\r\n",
    );
    #[cfg(all(
        any(any()                      , feature = "ble-sync-flash-probe"),
        not(feature = "ble-persistent-fido-probe")
    ))]
    board::write(
        &p.UART0,
        b"HY0020 experimental BLE RAM FIDO; flash probe enabled\r\n",
    );
    #[cfg(feature = "ble-persistent-fido-probe")]
    board::write(
        &p.UART0,
        b"HY0020 experimental BLE persistent FIDO; trial media writes enabled\r\n",
    );
    let version = unsafe { core::ptr::read_volatile(0x3014 as *const u32) };
    let magic = unsafe { core::ptr::read_volatile(0x3004 as *const u32) };
    let variant = unsafe { core::ptr::read_volatile(0x3010 as *const u32) };
    assert!(magic == 0x51b1_e5db && variant == 132 && version == raw::SD_VERSION);
    let config = nrf_softdevice::Config {
        clock: Some(raw::nrf_clock_lf_cfg_t {
            source: raw::NRF_CLOCK_LF_SRC_RC as u8,
            rc_ctiv: 16,
            rc_temp_ctiv: 2,
            accuracy: raw::NRF_CLOCK_LF_ACCURACY_500_PPM as u8,
        }),
        conn_gatts: Some(raw::ble_gatts_conn_cfg_t {
            hvn_tx_queue_size: 4,
        }),
        conn_gatt: Some(raw::ble_gatt_conn_cfg_t { att_mtu: 23 }),
        ..Default::default()
    };
    let sd = Softdevice::enable(&config);
    let server = SERVER.init(Server::new(sd).unwrap());
    let sd: &'static Softdevice = sd;
    #[cfg(feature = "ble-event-pump-core")]
    let pump: &'static manekey_nrf52832::ble_event_pump::BleEventPump = {
        static PUMP: StaticCell<manekey_nrf52832::ble_event_pump::BleEventPump> = StaticCell::new();
        PUMP.init(manekey_nrf52832::ble_event_pump::BleEventPump::new(
            alloc::boxed::Box::pin(async move { sd.run_ble().await }),
        ))
    };
    #[cfg(any(
        feature = "ble-single-event-pump-probe",
        any()                                     ,
        feature = "ble-piv-only-card-probe",
        feature = "ble-openpgp-only-card-probe"
    ))]
    pump.prime_before_executor().expect("BLE event pump bootstrap");
    #[cfg(all(feature = "ble-single-journal-probe", feature = "ble-fido-1k"))]
    {
        use manekey_platform_support::object_media::Flash;
        let flash = trial_flash!(pump);
        manekey_nrf52832::fido_media::check_single_padding(|offset, out| {
            flash.read(offset, out)
        })
        .expect("incompatible FIDO media padding");
    }
    p.TIMER2.tasks_stop.write(|w| unsafe { w.bits(1) });
    p.TIMER2.mode.reset();
    p.TIMER2.bitmode.write(|w| unsafe { w.bits(3) });
    p.TIMER2.prescaler.write(|w| unsafe { w.bits(4) });
    p.TIMER2.tasks_clear.write(|w| unsafe { w.bits(1) });
    p.TIMER2.tasks_start.write(|w| unsafe { w.bits(1) });
    #[cfg(all(
        feature = "ble-persistent-bond-probe",
        not(any()                                  )
    ))]
    let bond_healthy = match load_trial_bond(
        #[cfg(feature = "ble-event-pump-core")]
        pump,
    ) {
        Ok(()) => true,
        Err(()) => {
            board::write(&p.UART0, b"HY0020 bond unavailable; BLE disabled\r\n");
            false
        }
    };
    #[cfg(not(all(
        feature = "ble-persistent-bond-probe",
        not(any()                                  )
    )))]
    let bond_healthy = true;
    #[cfg(feature = "ble-uart-3ap-probe")]
    let owner = initialize_card_owner(
        sd,
        #[cfg(feature = "ble-event-pump-core")]
        pump,
    );
    let state = initialize_state(
        sd,
        #[cfg(feature = "ble-event-pump-core")]
        pump,
    );
    server
        .fido
        .control_point_length_set(&(PACKET as u16))
        .unwrap();
    server
        .fido
        .service_revision_bitfield_set(&FIDO2_SERVICE_REVISION_BIT)
        .unwrap();
    server
        .fido
        .service_revision_set(&String::try_from(FIDO_SERVICE_REVISION).unwrap())
        .unwrap();
    run_services(
        sd,
        server,
        state,
        &p.UART0,
        bond_healthy,
        #[cfg(feature = "ble-event-pump-core")]
        pump,
        #[cfg(feature = "ble-uart-3ap-probe")]
        owner,
    )
}

#[inline(never)]
fn initialize_state(
    sd: &'static Softdevice,
    #[cfg(feature = "ble-event-pump-core")]
    pump: &'static manekey_nrf52832::ble_event_pump::BleEventPump,
) -> &'static RefCell<State> {
    let mut entropy = HmacDrbgEntropy::new(SdEntropy(sd)).unwrap();
    #[cfg(feature = "ble-physical-up-probe")]
    let presence = Presence::new();
    #[cfg(not(feature = "ble-physical-up-probe"))]
    let presence = Presence::new("experimental BLE Always UP");
    #[cfg(not(feature = "ble-persistent-fido-probe"))]
    let backend = TrustedDispatcher::new_with_transports(
        Storage::new(StubStorage::new()),
        presence,
        UnavailableUserVerification,
        UnconfiguredPinUvAuth::new(),
        FlashPrivateKeyStore,
        entropy,
        &[b"ble"],
    );
    #[cfg(all(
        feature = "ble-persistent-fido-probe",
        not(feature = "ble-uart-3ap-probe")
    ))]
    let backend = {
        let flash = trial_flash!(pump);
        let mut records = Storage::new(manekey_nrf52832::fido_media::credentials_with(flash));
        let (keys, pin) =
            manekey_nrf52832::managed::open_backends_with(&mut records, &mut entropy, flash);
        TrustedDispatcher::new_with_transports(
            records,
            presence,
            UnavailableUserVerification,
            pin,
            keys,
            entropy,
            &[b"ble"],
        )
    };
    #[cfg(not(feature = "ble-uart-3ap-probe"))]
    let arbiter = ARBITER.init(manekey::frontend::ingress::IngressArbiter::new(backend));
    #[cfg(feature = "ble-uart-3ap-probe")]
    let arbiter =
        manekey::frontend::ingress::IngressArbiter::init_in_place(ARBITER.uninit(), |gate| {
            manekey::frontend::ingress::external_apdu::FidoGate::init_in_place(
                gate,
                &CARD_RESERVED,
                |dispatcher| {
                    let flash = trial_flash!(pump);
                    TrustedDispatcher::try_initialize_in_place_with_backends_and_observer(
                        dispatcher,
                        |slot| {
                            Storage::initialize_in_place(slot, |backend| {
                                backend.write(manekey_nrf52832::fido_media::credentials_with(flash))
                            })
                        },
                        presence,
                        UnavailableUserVerification,
                        |records, entropy| {
                            let (keys, pin) = manekey_nrf52832::managed::open_backends_with(
                                records, entropy, flash,
                            );
                            Ok::<_, core::convert::Infallible>((pin, keys))
                        },
                        entropy,
                        &[b"ble"],
                        manekey::presence::NoPresenceObserver,
                    )
                    .unwrap()
                },
            )
        });
    STATE.init_with(|| {
        RefCell::new(State {
            fido: ArbitratedBle::new(
                PACKET,
                manekey::frontend::ingress::IngressId::new(
                    manekey::frontend::ingress::IngressKind::Ble,
                    0,
                ),
            ),
            arbiter,
            tx: BleNotificationEgress::new(),
            settling_disconnect: false,
            keepalive_rate: manekey_nrf52832::ble_keepalive::KeepaliveRate::default(),
        })
    })
}

#[inline(never)]
fn run_services(
    sd: &'static Softdevice,
    server: &'static Server,
    state: &'static RefCell<State>,
    uart: &nrf52832_pac::UART0,
    bond_healthy: bool,
    #[cfg(feature = "ble-event-pump-core")]
    pump: &'static manekey_nrf52832::ble_event_pump::BleEventPump,
    #[cfg(feature = "ble-uart-3ap-probe")] owner: &'static mut CardOwner,
) -> ! {
    #[cfg(not(feature = "ble-persistent-fido-probe"))]
    board::write(uart, b"HY0020 BLE RAM FIDO ready\r\n");
    #[cfg(feature = "ble-persistent-fido-probe")]
    if bond_healthy {
        board::write(uart, b"HY0020 BLE persistent FIDO ready\r\n");
    } else {
        board::write(uart, b"HY0020 BLE disabled; UART only candidate\r\n");
    }

    #[cfg(all(
        not(any()                      ),
        not(feature = "ble-sync-flash-probe")
    ))]
    let _ = block_on(select(
        join(sd.run(), serve(sd, server, state, uart)),
        wait_for_stop(uart),
    ));

















    #[cfg(all(
        feature = "ble-sync-flash-probe",
        not(feature = "ble-persistent-fido-probe")
    ))]
    let _ = block_on(select(
        sd.run_ble(),
        join(
            select(serve(sd, server, state, uart), wait_for_stop(uart)),
            connected_sync_flash_probe(uart),
        ),
    ));
    #[cfg(all(
        feature = "ble-persistent-fido-probe",
        not(feature = "ble-uart-fido-probe"),
        not(feature = "ble-event-pump-core")
    ))]
    let _ = block_on(select(
        sd.run_ble(),
        select(
            manekey_nrf52832::ble_service_gate::run_if_bond_healthy(
                bond_healthy,
                serve(sd, server, state, uart),
            ),
            wait_for_stop(uart),
        ),
    ));
    #[cfg(all(
        feature = "ble-uart-fido-probe",
        not(feature = "ble-event-pump-core")
    ))]
    let _ = block_on(select(
        sd.run_ble(),
        select(
            join(
                manekey_nrf52832::ble_service_gate::run_if_bond_healthy(
                    bond_healthy,
                    serve(sd, server, state, uart),
                ),
                uart_fido_task(
                    sd,
                    state,
                    uart,
                    #[cfg(feature = "ble-uart-3ap-probe")]
                    owner,
                ),
            ),
            wait_for_stop(uart),
        ),
    ));
    #[cfg(all(feature = "ble-event-pump-core", feature = "ble-uart-3ap-probe"))]
    let _ = block_on(select(
        poll_fn(|cx| match pump.poll_outer(cx) {
            Ok(()) => Poll::Pending,
            Err(error) => {










                let _ = error;
                Poll::Ready(())
            },
        }),
        select(
            join(
                manekey_nrf52832::ble_service_gate::run_if_bond_healthy(
                    bond_healthy,
                    serve(sd, server, state, uart, pump),
                ),
                uart_fido_task(sd, state, uart, owner),
            ),
            wait_for_stop(uart),
        ),
    ));
    #[cfg(all(feature = "ble-event-pump-core", not(feature = "ble-uart-3ap-probe")))]
    let _ = block_on(select(
        poll_fn(|cx| match pump.poll_outer(cx) {
            Ok(()) => Poll::Pending,
            Err(_) => Poll::Ready(()),
        }),
        select(
            manekey_nrf52832::ble_service_gate::run_if_bond_healthy(
                bond_healthy,
                serve(sd, server, state, uart, pump),
            ),
            wait_for_stop(uart),
        ),
    ));
    #[cfg(feature = "ble-sync-flash-probe")]
    if manekey_nrf52832::sync_sd_flash::quarantined() {
        board::write(uart, b"HY0020 SYNC FLASH quarantined\r\n");
        loop {
            cortex_m::asm::nop();
        }
    }
    let status = unsafe { raw::sd_softdevice_disable() };
    if status == raw::NRF_SUCCESS {
        board::write(uart, b"HY0020 BLE stopped; SD disable=00000000\r\n");
    }

    loop {
        cortex_m::asm::nop();
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        cortex_m::asm::nop();
    }
}
