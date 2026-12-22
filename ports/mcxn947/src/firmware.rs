
use core::{panic::PanicInfo, ptr::addr_of_mut, sync::atomic::AtomicBool};

use manekey::presence::{PresenceCondition, PresenceStatus, StableRelease, TimedPresenceState};
use manekey::{
    application::ObjectError,
    authorization::{AuthorizationClock, AuthorizationGrant, AuthorizationSession},
    crypto_service::{
        CryptoError,
        aes::{Aes256BlockBackend, Aes256Error, SoftwareAes256Block},
        entropy::{EntropyError, EntropySource},
        hash::{Sha256Backend, Sha256Error, for_each_sha256_block, verify_sha256_backend},
        p256::{
            P256PointOperations, P256PrehashSigner, P256Signature, p256_private_scalar_is_valid,
        },
        rsa::NoRsa,
    },
    ctaphid::{
        crypto::{
            Es256Backend, Es256Error, P256EcdhBackend, P256EcdhError, Sha256ClientPinCrypto,
            encode_es256_der, verify_p256_ecdh_backend,
        },
        pin_uv_auth::PinUvAuthTokenClock,
    },
    frontend::{
        ccid::CCID_HEADER_LEN,
        ctaphid::CtaphidReportFrontend,
        ingress::{
            IngressArbiter, IngressId, IngressKind,
            external_apdu::{FidoGate, ccid_three_app_router},
        },
    },
    presence::UserPresence,
    transport::usb::ccid_polling_session::Session,
};
use manekey_platform_support::{
    composite_maintenance::{NativeRequest, Shared},
    composite_setup_serial::SetupSerial,
    composite_setup_worker::SetupWorker,
    object_media::{deferred_commit, deferred_maintenance, paired_maintenance::OpenPgpProfile},
};
use zeroize::Zeroize;

use crate::{
    applications, fido,
    media::{Media, OPENPGP, PIV, SNAPSHOT_BYTES},
    rom_flash::RomFlash,
    usb_io,
};

const HEAP_SIZE: usize = 112 * 1024;
const CCID_LEN: usize = 4096 + CCID_HEADER_LEN;
const HID: IngressId = IngressId::new(IngressKind::UsbHid, 0);

#[global_allocator]
static ALLOCATOR: embedded_alloc::LlffHeap = embedded_alloc::LlffHeap::empty();
#[repr(align(8))]
struct Heap([u8; HEAP_SIZE]);
static mut HEAP: Heap = Heap([0; HEAP_SIZE]);

unsafe extern "C" {
    fn manekey_now_ms() -> u64;

    fn manekey_sw2_pressed() -> bool;
    fn manekey_up_led(waiting: bool);
    fn manekey_uart_read() -> i32;
    fn manekey_uart_write(data: *const u8, length: u32);
    fn manekey_p256_point(scalar: *const u8, peer: *const u8, output: *mut u8) -> bool;







    fn manekey_p256_sign(
        scalar: *const u8,
        generator: *const u8,
        digest: *const u8,
        output: *mut u8,
    ) -> bool;
    fn manekey_aes_block(key: *const u8, block: *mut u8, decrypt: bool) -> bool;
    fn manekey_sha256_block(block: *const u8, digest: *mut u8, first: bool) -> bool;
    fn manekey_entropy(data: *mut u8, length: u32) -> bool;
}

fn log(message: &[u8]) {
    unsafe { manekey_uart_write(message.as_ptr(), message.len() as u32) };
}

fn halt(message: &[u8]) -> ! {
    unsafe { manekey_up_led(false) };
    log(message);
    loop {
        cortex_m::asm::wfi();
    }
}

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    halt(b"ManeKey halted\r\n")
}

fn now() -> u64 {
    unsafe { manekey_now_ms() }
}

#[derive(Clone, Copy)]
struct Clock;
impl AuthorizationClock for Clock {
    fn now_ms(&self) -> u64 {
        now()
    }
}
impl PinUvAuthTokenClock for Clock {
    fn now_ms(&self) -> u64 {
        now()
    }
}

#[derive(Clone, Copy)]
struct Entropy;
impl EntropySource for Entropy {
    fn fill_entropy(&mut self, output: &mut [u8]) -> Result<(), EntropyError> {
        let len = u32::try_from(output.len()).map_err(|_| EntropyError::Unavailable)?;
        if unsafe { manekey_entropy(output.as_mut_ptr(), len) } {
            Ok(())
        } else {
            output.zeroize();
            Err(EntropyError::Unavailable)
        }
    }
}


pub(crate) struct ElsSha256;

impl Sha256Backend for ElsSha256 {
    fn digest(&mut self, data: &[u8]) -> Result<[u8; 32], Sha256Error> {
        self.digest_parts(&[data])
    }

    fn digest_parts(&mut self, parts: &[&[u8]]) -> Result<[u8; 32], Sha256Error> {
        let mut digest = [0; 32];
        let mut first = true;
        let result = for_each_sha256_block(parts, |block| {
            let ok = unsafe { manekey_sha256_block(block.as_ptr(), digest.as_mut_ptr(), first) };
            first = false;
            if ok {
                Ok(())
            } else {
                Err(Sha256Error::HardwareUnavailable)
            }
        });
        let answer = result.map(|()| digest);
        digest.zeroize();
        answer
    }
}

pub(crate) struct Els;
pub(crate) static ELS: Els = Els;

impl manekey::crypto_service::hash::SharedSha256 for Els {
    fn digest_parts(&self, parts: &[&[u8]]) -> Result<[u8; 32], Sha256Error> {
        ElsSha256.digest_parts(parts)
    }
}

fn aes_block(key: &[u8; 32], block: &mut [u8; 16], decrypt: bool) -> Result<(), Aes256Error> {
    if unsafe { manekey_aes_block(key.as_ptr(), block.as_mut_ptr(), decrypt) } {
        Ok(())
    } else {
        block.zeroize();
        Err(Aes256Error::HardwareUnavailable)
    }
}

impl manekey::piv::p256_backend::SharedAdminAes for Els {
    fn encrypt_block(&self, key: &[u8; 32], block: &mut [u8; 16]) -> Result<(), Aes256Error> {
        aes_block(key, block, false)
    }
}

impl Aes256BlockBackend for Els {
    fn encrypt_block(&mut self, key: &[u8; 32], block: &mut [u8; 16]) -> Result<(), Aes256Error> {
        aes_block(key, block, false)
    }

    fn decrypt_block(&mut self, key: &[u8; 32], block: &mut [u8; 16]) -> Result<(), Aes256Error> {
        aes_block(key, block, true)
    }
}


pub(crate) struct ElsWrappingKey(pub zeroize::Zeroizing<[u8; 32]>);

impl manekey::crypto_service::key_wrap::OpaqueAes256Blocks for ElsWrappingKey {
    fn encrypt(&mut self, block: &mut [u8; 16]) -> Result<(), ()> {
        aes_block(&self.0, block, false).map_err(|_| ())
    }

    fn decrypt(&mut self, block: &mut [u8; 16]) -> Result<(), ()> {
        aes_block(&self.0, block, true).map_err(|_| ())
    }
}

































































































fn verify_aes_backend() -> Result<(), Aes256Error> {
    let key = [0x27; 32];
    let input = [0x59; 16];
    let mut expected = input;
    let mut observed = input;
    SoftwareAes256Block.encrypt_block(&key, &mut expected)?;
    aes_block(&key, &mut observed, false)?;
    if observed != expected {
        return Err(Aes256Error::HardwareUnavailable);
    }
    aes_block(&key, &mut observed, true)?;
    if observed != input {
        return Err(Aes256Error::HardwareUnavailable);
    }
    Ok(())
}

const GENERATOR: [u8; 65] = [
    4, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
    0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2,
    0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e,
    0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51,
    0xf5,
];

fn point_multiply(scalar: &[u8; 32], peer: &[u8; 65], out: &mut [u8; 65]) -> Result<(), ()> {
    use manekey::crypto_service::p256::p256_public_point_is_valid;
    let success = p256_private_scalar_is_valid(scalar)
        && p256_public_point_is_valid(peer)
        && unsafe {
            manekey_p256_point(scalar.as_ptr(), peer[1..].as_ptr(), out[1..].as_mut_ptr())
        };
    out[0] = 4;
    if success && p256_public_point_is_valid(out) {
        Ok(())
    } else {
        out.zeroize();
        Err(())
    }
}

impl P256PointOperations for Els {
    fn public_key(&self, scalar: &[u8; 32], out: &mut [u8; 65]) -> Result<(), ()> {
        point_multiply(scalar, &GENERATOR, out)
    }

    fn ecdh(&self, scalar: &[u8; 32], peer: &[u8; 65], out: &mut [u8; 32]) -> Result<(), ()> {
        let mut point = zeroize::Zeroizing::new([0; 65]);
        out.zeroize();
        point_multiply(scalar, peer, &mut point)?;
        out.copy_from_slice(&point[1..33]);
        Ok(())
    }
}

impl P256EcdhBackend for Els {
    fn public_key_xy(&mut self, scalar: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), P256EcdhError> {
        if !p256_private_scalar_is_valid(scalar) {
            return Err(P256EcdhError::InvalidKey);
        }
        let mut point = [0u8; 65];
        self.public_key(scalar, &mut point)
            .map_err(|_| P256EcdhError::HardwareUnavailable)?;
        Ok((
            point[1..33].try_into().unwrap(),
            point[33..].try_into().unwrap(),
        ))
    }

    fn ecdh(
        &mut self,
        scalar: &[u8; 32],
        x: &[u8; 32],
        y: &[u8; 32],
    ) -> Result<[u8; 32], P256EcdhError> {
        use manekey::crypto_service::p256::p256_public_point_is_valid;
        let mut peer = [4u8; 65];
        peer[1..33].copy_from_slice(x);
        peer[33..].copy_from_slice(y);
        if !p256_private_scalar_is_valid(scalar) || !p256_public_point_is_valid(&peer) {
            return Err(P256EcdhError::InvalidKey);
        }
        let mut shared = [0u8; 32];
        P256PointOperations::ecdh(self, scalar, &peer, &mut shared)
            .map_err(|_| P256EcdhError::HardwareUnavailable)?;
        Ok(shared)
    }
}

pub(crate) type FidoPinCrypto = Sha256ClientPinCrypto<ElsSha256, Els, Els>;

pub(crate) fn fido_pin_crypto() -> FidoPinCrypto {
    Sha256ClientPinCrypto::new_with_backends(ElsSha256, Els, Els)
}

impl P256PrehashSigner for Els {
    fn sign(&self, scalar: &[u8; 32], digest: &[u8]) -> Result<P256Signature, CryptoError> {
        if !p256_private_scalar_is_valid(scalar) {
            return Err(CryptoError::InvalidKey);
        }
        // ECDSA bits2int for this byte-aligned curve order.
        let mut prehash = zeroize::Zeroizing::new([0u8; 32]);
        let len = digest.len().min(prehash.len());
        if len == 0 {
            return Err(CryptoError::InvalidSignature);
        }
        prehash[32 - len..].copy_from_slice(&digest[..len]);
        let mut signature = zeroize::Zeroizing::new([0u8; 64]);
        if !unsafe {
            manekey_p256_sign(
                scalar.as_ptr(),
                GENERATOR[1..].as_ptr(),
                prehash.as_ptr(),
                signature.as_mut_ptr(),
            )
        } {
            return Err(CryptoError::Backend);
        }
        P256Signature::try_from(signature.as_slice()).map_err(|_| CryptoError::Backend)
    }
}

pub(crate) struct ElsEs256;

impl ElsEs256 {
    fn sign_parts<'a>(
        scalar: &[u8; 32],
        parts: &[&[u8]],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Es256Error> {
        let digest = ElsSha256
            .digest_parts(parts)
            .map_err(|_| Es256Error::HardwareUnavailable)?;
        let signature = ELS.sign(scalar, &digest).map_err(|error| match error {
            CryptoError::InvalidKey => Es256Error::InvalidPrivateKey,
            _ => Es256Error::HardwareUnavailable,
        })?;
        encode_es256_der(&signature, output)
    }
}

impl Es256Backend for ElsEs256 {
    fn public_key_xy(&mut self, scalar: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), Es256Error> {
        Els.public_key_xy(scalar).map_err(|error| match error {
            P256EcdhError::InvalidKey => Es256Error::InvalidPrivateKey,
            P256EcdhError::HardwareUnavailable => Es256Error::HardwareUnavailable,
        })
    }

    fn sign_der<'a>(
        &mut self,
        scalar: &[u8; 32],
        message: &[u8],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Es256Error> {
        Self::sign_parts(scalar, &[message], output)
    }

    fn sign_webauthn_der<'a>(
        &mut self,
        scalar: &[u8; 32],
        auth_data: &[u8],
        client_hash: &[u8; 32],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Es256Error> {
        Self::sign_parts(scalar, &[auth_data, client_hash], output)
    }
}


struct Button {
    state: TimedPresenceState,
    release: StableRelease,
    armed: bool,
}


impl Button {
    fn new() -> Self {
        Self {
            state: TimedPresenceState::new(30, 30_000),
            release: StableRelease::new(30),
            armed: false,
        }
    }
}


impl UserPresence for Button {
    fn is_present(&mut self) -> bool {
        self.state.is_confirmed()
    }
    fn begin_wait(&mut self) {
        self.begin_confirmation(PresenceCondition::Touch);
    }
    fn supports_hold(&self) -> bool {
        true
    }
    fn begin_confirmation(&mut self, condition: PresenceCondition) -> bool {
        self.release.reset();
        self.armed = false;
        self.state.set_stable_ticks(match condition {
            PresenceCondition::Touch => 30,
            PresenceCondition::HoldMillis(ms) => u64::from(ms).max(30),
        });
        self.state.begin_wait(now());
        unsafe { manekey_up_led(true) };
        true
    }
    fn poll(&mut self) -> PresenceStatus {
        let time = now();
        let pressed = unsafe { manekey_sw2_pressed() };
        self.armed |= self.release.poll(time, pressed);
        let status = self.state.poll(time, self.armed && pressed);
        if status != PresenceStatus::Pending {
            unsafe { manekey_up_led(false) };
        }
        status
    }
    fn cancel(&mut self) {
        self.state.cancel();
        unsafe { manekey_up_led(false) };
    }
}






fn presence() -> impl UserPresence {
    Button::new()
}

fn initialize_cards(
    queue: &Shared,
    request: &NativeRequest,
    flash: Media<RomFlash>,
    piv: &AuthorizationSession,
    piv_grant: AuthorizationGrant,
    pgp: &AuthorizationSession,
    pgp_grant: AuthorizationGrant,
    time: u64,
) -> Result<(), ObjectError> {
    deferred_maintenance::initialize_pair_with_profile::<
        _,
        _,
        _,
        _,
        _,
        SNAPSHOT_BYTES,
        { SNAPSHOT_BYTES - 64 },
        SNAPSHOT_BYTES,
        { SNAPSHOT_BYTES - 64 },
    >(
        queue,
        request,
        flash,
        PIV,
        OPENPGP,
        Entropy,
        Clock,
        NoRsa,
        NoRsa,
        OpenPgpProfile::EccOnly,
        piv,
        piv_grant,
        pgp,
        pgp_grant,
        time,
        || fido::open(flash, Entropy, Clock, ElsSha256, presence(), true).map(drop),
    )
}

#[inline(never)]
fn setup(flash: Media<RomFlash>) -> ! {
    let queue: Shared = Shared::new();
    let mut serial = SetupSerial::new();
    let mut worker = SetupWorker::new(presence(), false);
    let mut last_input = now();
    log(b"ManeKey setup ready\r\n");
    loop {
        match unsafe { manekey_uart_read() } {
            -2 => serial.disconnect(&queue),
            -1 => {
                if now().saturating_sub(last_input) >= 5000 {
                    serial.timeout(&queue);
                    last_input = now();
                }
            }
            byte => {
                last_input = now();
                if let Some(mut response) = serial.push_with_short_status(&queue, byte as u8) {
                    log(&response);
                    response.zeroize();
                }
            }
        }
        worker.poll_with_card_authorization_clock(
            &queue,
            now,
            || {
                deferred_commit::preflight_blank_pair::<_, SNAPSHOT_BYTES, SNAPSHOT_BYTES>(
                    &flash, PIV, OPENPGP,
                )
                .is_ok()
                    && fido::preflight_setup(flash).is_ok()
            },
            |request, piv, piv_grant, pgp, pgp_grant, time| {
                initialize_cards(&queue, request, flash, piv, piv_grant, pgp, pgp_grant, time)
                    .is_ok()
            },
        );
    }
}

#[unsafe(no_mangle)]
extern "C" fn manekey_run() -> ! {
    // CPU0 startup calls this exactly once. IRQs never access the Rust heap.
    unsafe { ALLOCATOR.init(addr_of_mut!(HEAP.0).cast::<u8>() as usize, HEAP_SIZE) };
    log(b"ManeKey FRDM-MCXN947 physical SW2\r\n");
    let mut probe = [0u8; 16];
    if Entropy.fill_entropy(&mut probe).is_err() {
        halt(b"ManeKey entropy unavailable\r\n");
    }
    probe.zeroize();
    if verify_sha256_backend(&mut ElsSha256).is_err() {
        halt(b"ManeKey ELS SHA-256 self-test failed\r\n");
    }
    if verify_aes_backend().is_err() || verify_p256_ecdh_backend(&mut Els).is_err() {
        halt(b"ManeKey ELS AES/PKC ECDH self-test failed\r\n");
    }
    log(b"ManeKey ELS AES/PKC ECDH self-test passed\r\n");
    let flash = unsafe { RomFlash::initialize() }
        .unwrap_or_else(|_| halt(b"ManeKey Flash unavailable\r\n"));
    let cards = match applications::open_existing(flash, Entropy, Entropy, Clock) {
        Ok(cards) => cards,
        Err(_) => setup(flash),
    };
    serve(flash, cards)
}

#[inline(never)]
fn serve(flash: Media<RomFlash>, cards: applications::Owner<RomFlash, Entropy, Clock>) -> ! {
    let fido =
        fido::open(flash, Entropy, Clock, ElsSha256, presence(), false).unwrap_or_else(|error| {
            match error {
                ObjectError::Denied => halt(b"ManeKey FIDO credential binding unavailable\r\n"),
                ObjectError::Corrupt => halt(b"ManeKey FIDO journal invalid\r\n"),
                _ => halt(b"ManeKey FIDO provider or storage unavailable\r\n"),
            }
        });
    let reservation = AtomicBool::new(false);
    let mut owner = IngressArbiter::new(FidoGate::new(fido, &reservation));
    let mut hid = CtaphidReportFrontend::new();
    let mut ccid = Session::<_, CCID_LEN>::new(ccid_three_app_router::<_, 4096>(cards));
    let mut report = [0u8; 64];
    let mut packet = [0u8; 512];
    let mut generation = 0;
    let mut next_poll = 0;
    if !usb_io::start() {
        halt(b"ManeKey USB unavailable\r\n");
    }
    log(if cfg!(feature = "task") {
        b"ManeKey USB Task ready\r\n"
    } else if cfg!(feature = "dual-core") {
        b"ManeKey USB Dual Core ready\r\n"
    } else if cfg!(feature = "trustzone") {
        b"ManeKey USB TrustZone ready\r\n"
    } else {
        b"ManeKey USB Direct ready\r\n"
    });

    loop {
        let current = usb_io::generation();
        if current != generation {
            hid.on_link_lost(&mut owner, HID);
            ccid.disconnect(&mut owner);
            ccid.set_packet_size(usb_io::bulk_size());
            generation = current;
        }
        let abort = usb_io::take_abort(generation);
        if abort != 0 {
            ccid.abort(&mut owner, abort as u8, (abort >> 8) as u8);
        }
        if hid.current_report().is_none()
            && usb_io::read(1, generation, &mut report) == Some(report.len())
        {
            hid.handle_report(&mut owner, HID, report);
        }
        report.zeroize();
        if let Some(data) = hid.current_report() {
            if usb_io::write(0x81, generation, data) {
                hid.advance_report();
            }
        }

        if ccid.pending_packet().is_none() {
            if let Some(len) = usb_io::read(2, generation, &mut packet) {
                let _ = ccid.receive(&mut owner, &packet[..len]);
                packet[..len].zeroize();
            }
        }
        if let Some(data) = ccid.pending_packet() {
            if usb_io::write(0x82, generation, data) {
                let _ = ccid.advance(data.len());
            }
        }
        usb_io::idle();
        let time = now();
        if time >= next_poll {
            next_poll = time + 25;
            hid.poll(&mut owner, HID);
            let _ = ccid.poll(&mut owner);
        }
    }
}
