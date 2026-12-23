// SPDX-License-Identifier: AGPL-3.0-only

use manekey::{
    application::{ApplicationId, ObjectBackend, ObjectError, ObjectKind},
    authorization::{AuthorizationSession, Operation, RequestScope, VerificationFlow},
    boundary::host_apdu_worker::HostApduWorker,
    ctaphid::{
        crypto::{Aes256BlockBackend, SoftwareAes256Block},
        entropy::EntropySource,
    },
    frontend::apdu::{ApduHandler, ApduOutcome},
    frontend::ccid::CcidFrontend,
    piv::{ADMIN_KEY_OBJECT, AID, AdminBackend, Interface, PIN_STATE_OBJECT, PivApplication, Slot},
    transport::usb::{ccid_bulk::CcidBulkAssembler, ccid_control::CcidAbortControl},
};
use manekey_host_runtime::{HostPivBackend, read_private_input};
use manekey_linux_uhid::backend::OsEntropy;
use manekey_linux_uhid::confirmation::{CliConfirmations, Verb};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        net::{UnixDatagram, UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

const CAPACITY: usize = 16 * 1024 + 32;
fn error<E: std::fmt::Debug>(value: E) -> io::Error {
    io::Error::other(format!("{value:?}"))
}

fn operator_grant(
    store: &HostPivBackend,
    hub: &CliConfirmations,
    verb: Verb,
    scope: RequestScope,
) -> io::Result<manekey::authorization::AuthorizationGrant> {
    let mut flow = VerificationFlow::new(hub.provider(verb));
    flow.begin(scope, store.now_ms(), 30_000).map_err(error)?;
    loop {
        if let Some(grant) = flow.poll(scope, store.now_ms()).map_err(error)? {
            return Ok(grant);
        }
        thread::sleep(Duration::from_millis(5));
    }
}
fn initialize(directory: &Path, pin_file: &Path, puk_file: &Path) -> io::Result<()> {
    let confirmations = CliConfirmations::new(30_000)?;
    confirmations.start_input();
    let mut pin = Zeroizing::new([0xff; 8]);
    let bytes = read_private_input(pin_file, 8).map_err(error)?;
    if !(6..=8).contains(&bytes.len()) || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(io::Error::other(
            "PIN file must contain 6 to 8 ASCII digits without newline",
        ));
    }
    pin[..bytes.len()].copy_from_slice(&bytes);
    let bytes = read_private_input(puk_file, 8).map_err(error)?;
    let puk = Zeroizing::new(
        <[u8; 8]>::try_from(bytes.as_slice())
            .map_err(|_| io::Error::other("PUK file must contain exactly 8 bytes"))?,
    );
    let mut store = HostPivBackend::open(directory).map_err(error)?;
    if store.kind(ApplicationId::Piv, PIN_STATE_OBJECT) != Err(ObjectError::Missing)
        || store.kind(ApplicationId::Piv, ADMIN_KEY_OBJECT) != Err(ObjectError::Missing)
    {
        return Err(io::Error::other(
            "PIV is not blank; initialization refuses to overwrite state",
        ));
    }
    let key_file = directory.join("admin-client-key");
    let key = match fs::symlink_metadata(&key_file) {
        Ok(_) => {
            let bytes = read_private_input(&key_file, 32).map_err(error)?;
            Zeroizing::new(
                <[u8; 32]>::try_from(bytes.as_slice())
                    .map_err(|_| io::Error::other("invalid private client key file"))?,
            )
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut key = Zeroizing::new([0; 32]);
            OsEntropy::open()?
                .fill_entropy(&mut key[..])
                .map_err(error)?;
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&key_file)?;
            file.write_all(&key[..])?;
            file.sync_all()?;
            fs::File::open(directory)?.sync_all()?;
            key
        }
        Err(e) => return Err(e),
    };
    let mut app = PivApplication::<CAPACITY>::new(Interface::Contact);
    let session = AuthorizationSession::new(ApplicationId::Piv, 1);
    store.begin_transaction().map_err(error)?;
    let result: io::Result<()> = (|| {
        for object in [PIN_STATE_OBJECT, ADMIN_KEY_OBJECT] {
            let scope = session
                .begin(Operation::Write, Some(object))
                .map_err(error)?;
            let grant = operator_grant(&store, &confirmations, Verb::Initialize, scope)?;
            let now = store.now_ms();
            if object == PIN_STATE_OBJECT {
                app.provision_pin(&mut store, &pin, &puk, &session, grant, now)
                    .map_err(error)?;
            } else {
                app.provision_admin(&mut store, &key, &session, grant, now)
                    .map_err(error)?;
            }
            session.finish();
        }
        Ok(())
    })();
    store.finish_transaction(result.is_ok()).map_err(error)?;
    result?;
    eprintln!(
        "PIV initialized. Administration client key is stored privately at {}",
        key_file.display()
    );
    Ok(())
}

struct SocketPath {
    path: PathBuf,
    device: u64,
    inode: u64,
}
impl SocketPath {
    fn protect(path: PathBuf) -> io::Result<Self> {
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let metadata = fs::symlink_metadata(&path)?;
        Ok(Self {
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}
impl Drop for SocketPath {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|m| {
            m.file_type().is_socket() && m.dev() == self.device && m.ino() == self.inode
        }) {
            let _ = fs::remove_file(&self.path);
        }
    }
}
fn send(stream: &mut UnixStream, response: &[u8]) -> io::Result<()> {
    stream.write_all(response)
}
fn connection<A: ApduHandler<()>>(
    mut stream: UnixStream,
    control: &UnixDatagram,
    app: A,
    presence: Option<manekey_linux_uhid::backend::HostPresenceControl>,
) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    let mut frontend = CcidFrontend::with_apdu(app);
    let mut abort = CcidAbortControl::new();
    let mut abort_sequence = None;
    let mut incoming = CcidBulkAssembler::<{ CAPACITY + 10 }>::new();
    let mut output = Zeroizing::new(vec![0; CAPACITY + 12]);
    let mut extension = Instant::now();
    let mut last_request = None;
    let result = (|| {
        loop {
            let mut setup = [0; 9];
            match control.recv_from(&mut setup) {
                Ok((length, peer)) => {
                    let value = u16::from_le_bytes([setup[2], setup[3]]);
                    let candidate = (value as u8, (value >> 8) as u8);
                    let valid = length == 8
                        && setup[0] == 0x21
                        && setup[4..6] == [0, 0]
                        && abort_sequence.is_none_or(|current| current == candidate)
                        && abort.request(
                            setup[1],
                            value,
                            u16::from_le_bytes([setup[6], setup[7]]),
                            &[],
                        );
                    let accepted = valid
                        && abort.take().is_some_and(|(slot, sequence)| {
                            abort_sequence = Some((slot, sequence));
                            frontend.begin_abort(&mut (), slot, sequence)
                        });
                    if let Some(path) = peer.as_pathname() {
                        let _ = control.send_to(&[u8::from(!accepted)], path);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
            let mut bytes = Zeroizing::new([0; 1024]);
            let length = incoming.read_capacity().min(bytes.len());
            match stream.read(&mut bytes[..length]) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    if let Some(message) = incoming.push(&bytes[..n]).map_err(error)? {
                        let reply = frontend
                            .handle_message_or_defer(&mut (), message, &mut output)
                            .map_err(error)?;
                        if let Some(n) = reply {
                            if message[0] == 0x72
                                && abort_sequence == Some((message[5], message[6]))
                                && output[7] & 0xc0 == 0
                            {
                                abort_sequence = None;
                                abort.reset();
                            }
                            send(&mut stream, &output[..n])?;
                        }
                        output.as_mut_slice().zeroize();
                        incoming.reset();
                        extension = Instant::now();
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
            if let Some(n) = frontend.poll(&mut (), &mut output).map_err(error)? {
                let is_extension = output[7] & 0xc0 == 0x80;
                if !is_extension || extension.elapsed() >= Duration::from_millis(100) {
                    send(&mut stream, &output[..n])?;
                    extension = Instant::now();
                }
                output.as_mut_slice().zeroize();
            }
            if let Some(presence) = &presence {
                let request = presence.pending_request();
                if request != last_request {
                    if let Some(request) = request {
                        presence.print_prompt(request);
                    }
                    last_request = request;
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
    })();
    frontend.disconnect(&mut ());
    result
}
fn serve(directory: &Path, once: bool, fido_directory: Option<&Path>) -> io::Result<()> {
    if let Some(fido_directory) = fido_directory {
        manekey_linux_uhid::storage_gate::check_disjoint(directory, fido_directory)?;
        manekey_linux_uhid::storage_gate::check_fido(fido_directory)?;
    }
    if fido_directory.is_some() && !cfg!(feature = "composite") {
        return Err(io::Error::other("composite feature is disabled"));
    }
    if fido_directory.is_some() && !once {
        return Err(io::Error::other("composite sessions require --once"));
    }
    let mut store = HostPivBackend::open(directory).map_err(error)?;
    for object in [PIN_STATE_OBJECT, ADMIN_KEY_OBJECT] {
        if store.kind(ApplicationId::Piv, object) != Ok(ObjectKind::PrivateState) {
            return Err(io::Error::other("initialize PIV before serving"));
        }
    }
    let bulk_path = directory.join("ccid.sock");
    let control_path = directory.join("ccid-control.sock");
    let bulk = UnixListener::bind(&bulk_path)?;
    let _bulk_path = SocketPath::protect(bulk_path)?;
    let control = UnixDatagram::bind(&control_path)?;
    let _control_path = SocketPath::protect(control_path)?;
    control.set_nonblocking(true)?;
    eprintln!(
        "PIV local CCID endpoint ready at {}",
        directory.join("ccid.sock").display()
    );
    loop {
        let (stream, _) = bulk.accept()?;
        // Discard datagrams left by a previous transport session.
        let mut stale = [0; 9];
        while control.recv(&mut stale).is_ok() {}
        let result = if let Some(fido_directory) = fido_directory {
            #[cfg(feature = "composite")]
            {
                let (fido, confirmation, _root) = manekey_linux_uhid::fido_runtime::open(
                    fido_directory,
                    manekey::crypto_service::SignatureAlgorithm::Rs2562048,
                    manekey::ctaphid::pin_uv_auth::TokenTransport::SmartCard,
                )?;
                let input_confirmation = confirmation.clone();
                thread::spawn(move || {
                    manekey_linux_uhid::fido_runtime::read_confirmations(input_confirmation)
                });
                let app = manekey_host_runtime::composite::spawn_composite(
                    fido,
                    store,
                    Duration::from_secs(120),
                )?;
                connection(stream, &control, app, Some(confirmation))
            }
            #[cfg(not(feature = "composite"))]
            {
                let _ = fido_directory;
                return Err(io::Error::other("composite feature is disabled"));
            }
        } else {
            let worker = HostApduWorker::<CAPACITY, CAPACITY>::spawn(
                store,
                PivApplication::<CAPACITY>::new(Interface::Contact).with_chaining::<CAPACITY>(),
                Duration::from_secs(120),
            )?;
            connection(stream, &control, worker, None)
        };
        if let Err(e) = result {
            eprintln!("CCID session ended: {e}");
        }
        if once {
            break;
        }
        store = HostPivBackend::open(directory).map_err(error)?;
    }
    Ok(())
}
fn exchange(
    app: &mut PivApplication<CAPACITY>,
    store: &mut HostPivBackend,
    command: &[u8],
) -> io::Result<Zeroizing<Vec<u8>>> {
    match app.handle_apdu(store, command) {
        ApduOutcome::Reply(reply) if reply.status_word == 0x9000 => {
            Ok(Zeroizing::new(reply.data.to_vec()))
        }
        _ => Err(io::Error::other(
            "PIV management authorization or command failed",
        )),
    }
}
fn select(app: &mut PivApplication<CAPACITY>, store: &mut HostPivBackend) -> io::Result<()> {
    let mut command = vec![0, 0xa4, 4, 0, AID.len() as u8];
    command.extend_from_slice(AID);
    exchange(app, store, &command)?;
    Ok(())
}
fn manage(
    directory: &Path,
    key_file: &Path,
    slot: Slot,
    delete_key: bool,
    expected: Option<[u8; 32]>,
) -> io::Result<()> {
    let key = read_private_input(key_file, 32).map_err(error)?;
    let key: &[u8; 32] = key
        .as_slice()
        .try_into()
        .map_err(|_| io::Error::other("invalid client key length"))?;
    let mut store = HostPivBackend::open(directory).map_err(error)?;
    if let Some(expected) = expected {
        store
            .verify_key_binding(
                slot,
                &manekey::application::key_binding::KeyBinding {
                    owner: ApplicationId::Piv,
                    object: manekey::application::ObjectId(0xf100 | slot as u16),
                    spki_sha256: expected,
                },
            )
            .map_err(error)?;
    }
    let confirmations = CliConfirmations::new(30_000)?;
    confirmations.start_input();
    let session = AuthorizationSession::new(ApplicationId::Piv, 1);
    let scope = session
        .begin(
            Operation::Delete,
            Some(if delete_key {
                manekey::application::ObjectId(0xf100 | slot as u16)
            } else {
                slot.certificate_object()
            }),
        )
        .map_err(error)?;
    let report = store.inspect_key(slot).map_err(error)?;
    eprintln!(
        "delete target slot={:02x} key-spki-sha256={:02x?}",
        slot as u8, report.spki_sha256
    );
    let grant = operator_grant(&store, &confirmations, Verb::Delete, scope)?;
    grant.consume(scope, store.now_ms()).map_err(error)?;
    let mut app = PivApplication::<CAPACITY>::new(Interface::Contact);
    select(&mut app, &mut store)?;
    let challenge = exchange(
        &mut app,
        &mut store,
        &[0, 0x87, 0x0c, 0x9b, 4, 0x7c, 2, 0x81, 0, 0],
    )?;
    if challenge.len() != 20 || challenge[..4] != [0x7c, 18, 0x81, 16] {
        return Err(io::Error::other("invalid management challenge"));
    }
    let mut block = Zeroizing::new(<[u8; 16]>::try_from(&challenge[4..]).map_err(error)?);
    SoftwareAes256Block
        .encrypt_block(key, &mut block)
        .map_err(error)?;
    let mut proof = Zeroizing::new(vec![0, 0x87, 0x0c, 0x9b, 20, 0x7c, 18, 0x82, 16]);
    proof.extend_from_slice(&block[..]);
    exchange(&mut app, &mut store, &proof)?;
    if delete_key {
        app.delete_slot(&mut store, slot).map_err(error)?;
    } else {
        app.delete_certificate(&mut store, slot).map_err(error)?;
    }
    Ok(())
}
fn list(directory: &Path) -> io::Result<()> {
    let mut store = HostPivBackend::open(directory).map_err(error)?;
    let app = PivApplication::<CAPACITY>::new(Interface::Contact);
    let mut slots = [Slot::Authentication; 4];
    let count = app
        .certificate_slots(&mut store, &mut slots)
        .map_err(error)?;
    for slot in &slots[..count] {
        println!("{:02x}", *slot as u8);
    }
    Ok(())
}
fn reset(directory: &Path) -> io::Result<()> {
    let mut store = HostPivBackend::open(directory).map_err(error)?;
    let mut app = PivApplication::<CAPACITY>::new(Interface::Contact);
    let session = AuthorizationSession::new(ApplicationId::Piv, 1);
    let scope = session.begin(Operation::Reset, None).map_err(error)?;
    let confirmations = CliConfirmations::new(30_000)?;
    confirmations.start_input();
    let grant = operator_grant(&store, &confirmations, Verb::Reset, scope)?;
    let now = store.now_ms();
    app.reset(&mut store, &session, grant, now).map_err(error)
}
fn public_key(directory: &Path, slot: Slot) -> io::Result<()> {
    let mut store = HostPivBackend::open(directory).map_err(error)?;
    let app = PivApplication::<CAPACITY>::new(Interface::Contact);
    let mut output = [0; 384];
    let (algorithm, length) = app
        .public_key(&mut store, slot, &mut output)
        .map_err(error)?;
    print!("{:02x} ", algorithm as u8);
    for byte in &output[..length] {
        print!("{byte:02x}");
    }
    println!();
    Ok(())
}
fn main() -> io::Result<()> {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    match arguments.as_slice() {
        [mode, directory, pin, puk] if mode == "init" => {
            initialize(Path::new(directory), Path::new(pin), Path::new(puk))
        }
        [mode, directory] if mode == "serve" => serve(Path::new(directory), false, None),
        [mode, directory, address] if mode == "serve-vpcd" => {
            let address = address
                .to_str()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| io::Error::other("invalid vpcd address"))?;
            let mut store = HostPivBackend::open(Path::new(directory)).map_err(error)?;
            for object in [PIN_STATE_OBJECT, ADMIN_KEY_OBJECT] {
                if store.kind(ApplicationId::Piv, object) != Ok(ObjectKind::PrivateState) {
                    return Err(io::Error::other("initialize PIV before serving"));
                }
            }
            let worker = HostApduWorker::<CAPACITY, CAPACITY>::spawn(
                store,
                PivApplication::<CAPACITY>::new(Interface::Contact).with_chaining::<CAPACITY>(),
                Duration::from_secs(120),
            )?;
            manekey_linux_uhid::vpcd::serve(address, worker)
        }
        [mode, directory, once] if mode == "serve" && once == "--once" => {
            serve(Path::new(directory), true, None)
        }
        [mode, directory, flag, fido, once]
            if mode == "serve" && flag == "--fido-storage" && once == "--once" =>
        {
            serve(Path::new(directory), true, Some(Path::new(fido)))
        }
        [mode, directory] if mode == "certificates" => list(Path::new(directory)),
        [mode, directory] if mode == "inspect" => {
            let mut store = HostPivBackend::open(Path::new(directory)).map_err(error)?;
            for slot in [
                Slot::Authentication,
                Slot::Signature,
                Slot::KeyManagement,
                Slot::CardAuthentication,
            ] {
                let report = match store.inspect_key(slot) {
                    Ok(report) => report,
                    Err(ObjectError::Missing) => continue,
                    Err(e) => return Err(error(e)),
                };
                println!(
                    "slot={:02x} algorithm={:?} capabilities={:?} policy={:?}",
                    slot as u8, report.capabilities.algorithm, report.capabilities, report.policy
                );
                println!("pkcs11-projection={:?}", report.pkcs11);
                println!("jwk-rfc7638-sha256={}", report.jwk_thumbprint_sha256);
                print!("spki-der-sha256=");
                for byte in report.spki_sha256 {
                    print!("{byte:02x}");
                }
                println!();
                if let Some(hash) = report.certificate_sha256 {
                    print!("certificate-der-sha256=");
                    for byte in hash {
                        print!("{byte:02x}");
                    }
                    println!();
                }
            }
            Ok(())
        }
        [mode, directory] if mode == "reset" => reset(Path::new(directory)),
        [mode, directory, slot] if mode == "public-key" => {
            let slot = slot
                .to_str()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
                .and_then(Slot::from_reference)
                .ok_or_else(|| io::Error::other("invalid PIV slot"))?;
            public_key(Path::new(directory), slot)
        }
        [mode, directory, key, slot] if mode == "delete-certificate" || mode == "delete-slot" => {
            let slot = slot
                .to_str()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
                .and_then(Slot::from_reference)
                .ok_or_else(|| io::Error::other("invalid PIV slot"))?;
            manage(
                Path::new(directory),
                Path::new(key),
                slot,
                mode == "delete-slot",
                None,
            )
        }
        [mode, directory, key, slot, expected]
            if mode == "delete-certificate" || mode == "delete-slot" =>
        {
            let slot = slot
                .to_str()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
                .and_then(Slot::from_reference)
                .ok_or_else(|| io::Error::other("invalid slot"))?;
            let expected = expected
                .to_str()
                .filter(|s| s.len() == 64 && s.is_ascii())
                .ok_or_else(|| io::Error::other("invalid SPKI hash"))?;
            let mut hash = [0; 32];
            for (index, byte) in hash.iter_mut().enumerate() {
                *byte =
                    u8::from_str_radix(&expected[index * 2..index * 2 + 2], 16).map_err(error)?;
            }
            manage(
                Path::new(directory),
                Path::new(key),
                slot,
                mode == "delete-slot",
                Some(hash),
            )
        }
        _ => Err(io::Error::other(
            "usage: piv-ccid init STORAGE PIN_FILE PUK_FILE | serve STORAGE [--once] | serve-vpcd STORAGE LOOPBACK:PORT | serve PIV --fido-storage FIDO --once (composite feature) | inspect STORAGE | certificates STORAGE | public-key STORAGE SLOT | reset STORAGE | delete-certificate/delete-slot STORAGE CLIENT_KEY_FILE SLOT [SPKI_SHA256_HEX]",
        )),
    }
}
