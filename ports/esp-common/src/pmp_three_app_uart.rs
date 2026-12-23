

use core::{mem::MaybeUninit, sync::atomic::AtomicBool};

use manekey::{
    boundary::{
        riscv_ecall::{
            RiscvPmpApduGate, RiscvPmpApduGateway, RiscvPmpApduWorkspace, RiscvPmpEcallBackend,
        },
        riscv_event_mailbox::RiscvUserEvent,
    },
    frontend::{
        apdu_router::ApduRouter,
        chunk_usb_link::ChunkUsbLink,
        fido_apdu::FidoApduFrontend,
        ingress::{
            IngressArbiter,
            external_apdu::{ExternalApdu, FidoGate, ccid_three_app_router},
        },
        internal::{InterconnectCtap2Frontend, InterconnectCtap2Outcome},
    },
    transport::interconnect::InterconnectDecoder,
};

type Backend = FidoGate<'static, RiscvPmpEcallBackend>;
type Card = ApduRouter<FidoApduFrontend, ExternalApdu<RiscvPmpApduGateway<'static>, 1026>>;
type Link = ChunkUsbLink<'static, Card>;
const MAX_FRAME: usize = 1040;

#[cfg_attr(feature = "c5-pmp-ap", unsafe(link_section = ".c5_pmp_product_shared"))]
#[cfg_attr(not(feature = "c5-pmp-ap"), unsafe(link_section = ".c6_pmp_shared"))]
static RESERVED: AtomicBool = AtomicBool::new(false);




#[cfg_attr(feature = "c5-pmp-ap", unsafe(link_section = ".c5_pmp_product_shared"))]
#[cfg_attr(not(feature = "c5-pmp-ap"), unsafe(link_section = ".c6_pmp_shared"))]
static mut APDU_WORKSPACE: RiscvPmpApduWorkspace = RiscvPmpApduWorkspace::new();
#[cfg_attr(feature = "c5-pmp-ap", unsafe(link_section = ".c5_pmp_product_shared"))]
#[cfg_attr(not(feature = "c5-pmp-ap"), unsafe(link_section = ".c6_pmp_shared"))]
static mut HID_REQUEST: [u8; 1024] = [0; 1024];
#[cfg_attr(feature = "c5-pmp-ap", unsafe(link_section = ".c5_pmp_product_shared"))]
#[cfg_attr(not(feature = "c5-pmp-ap"), unsafe(link_section = ".c6_pmp_shared"))]
static mut HID_RESPONSE: [u8; 4096] = [0; 4096];
#[cfg_attr(feature = "c5-pmp-ap", unsafe(link_section = ".c5_pmp_product_shared"))]
#[cfg_attr(not(feature = "c5-pmp-ap"), unsafe(link_section = ".c6_pmp_shared"))]
static mut CCID_REQUEST: [u8; 1040] = [0; 1040];
#[cfg_attr(feature = "c5-pmp-ap", unsafe(link_section = ".c5_pmp_product_shared"))]
#[cfg_attr(not(feature = "c5-pmp-ap"), unsafe(link_section = ".c6_pmp_shared"))]
static mut CCID_RESPONSE: [u8; 1040] = [0; 1040];
#[cfg_attr(feature = "c5-pmp-ap", unsafe(link_section = ".c5_pmp_product_shared"))]
#[cfg_attr(not(feature = "c5-pmp-ap"), unsafe(link_section = ".c6_pmp_shared"))]
static mut MUX: MaybeUninit<Mux> = MaybeUninit::uninit();

struct Mux {
    arbiter: IngressArbiter<Backend>,
    legacy: InterconnectCtap2Frontend<MAX_FRAME>,
    decoder: InterconnectDecoder<MAX_FRAME>,
    raw: [u8; MAX_FRAME],
    link: Link,
    chunk_in_flight: bool,
    stopped: bool,
}


pub unsafe fn initialize() {
    use core::sync::atomic::Ordering;
    RESERVED.store(false, Ordering::Relaxed);
    unsafe {
        (&raw mut APDU_WORKSPACE).write(RiscvPmpApduWorkspace::new());
        let gateway =
            RiscvPmpApduGateway::with_gate(RiscvPmpApduGate, &mut *(&raw mut APDU_WORKSPACE));
        let card = ccid_three_app_router::<_, 1026>(gateway);
        let link = ChunkUsbLink::new(
            &mut *(&raw mut HID_REQUEST),
            &mut *(&raw mut HID_RESPONSE),
            1,
            &mut *(&raw mut CCID_REQUEST),
            &mut *(&raw mut CCID_RESPONSE),
            card,
        );
        (&raw mut MUX).write(MaybeUninit::new(Mux {
            arbiter: IngressArbiter::new(FidoGate::new(RiscvPmpEcallBackend::manekey(), &RESERVED)),
            legacy: InterconnectCtap2Frontend::new(0),
            decoder: InterconnectDecoder::new(),
            raw: [0; MAX_FRAME],
            link,
            chunk_in_flight: false,
            stopped: false,
        }));
    }
}


pub unsafe fn process(kind: u32, byte: u8, output: &mut [u8]) -> (RiscvUserEvent, usize) {
    let mux = unsafe { (&raw mut MUX).cast::<Mux>().as_mut() }.expect("PMP UART initialized");
    mux.process(kind, byte, output)
}

impl Mux {
    fn stop(&mut self, reason: u32) -> (RiscvUserEvent, usize) {



        let _ = reason;
        self.stopped = true;
        self.legacy.disconnect(&mut self.arbiter);
        self.link.disconnect(&mut self.arbiter);
        (RiscvUserEvent::FrameError, 0)
    }

    fn process(&mut self, kind: u32, byte: u8, output: &mut [u8]) -> (RiscvUserEvent, usize) {
        self.legacy.poll_cancel(&mut self.arbiter);
        if self.stopped {
            let _ = self.link.poll(&mut self.arbiter, output);
            return (RiscvUserEvent::LinkClosed, 0);
        }
        if kind == 3 {
            return self.stop(1);
        }
        if kind == 1 && self.chunk_in_flight {
            if self.link.sent().is_err() {
                return self.stop(2);
            }
            self.chunk_in_flight = false;
        }
        if kind == 2 && self.link.needs_queue_drain() {
            self.decoder.reset();
            self.link.queues_drained();
        }
        if kind == 0 && self.link.needs_queue_drain() {
            return (RiscvUserEvent::NoResponse, 0);
        }
        if kind == 0 {
            let frame = match self.decoder.push(byte) {
                Ok(Some(frame)) => frame,
                Ok(None) => return (RiscvUserEvent::NoResponse, 0),
                Err(_) => return self.stop(3),
            };
            let channel = frame.channel();
            let len = match frame.encode_into(&mut self.raw) {
                Ok(len) => len,
                Err(_) => return self.stop(4),
            };
            if channel == self.legacy.channel() {
                for &encoded in &self.raw[..len] {
                    match self.legacy.push_byte(&mut self.arbiter, encoded, output) {
                        Ok(Some(InterconnectCtap2Outcome::Response { len })) => {
                            return (RiscvUserEvent::Response, len);
                        }
                        Ok(_) => {}
                        Err(_) => return self.stop(5),
                    }
                }
            } else {
                for &encoded in &self.raw[..len] {
                    if let Err(error) = self.link.receive_byte(&mut self.arbiter, encoded) {
                        return self.stop(0x100 | error_code(error));
                    }
                }
            }
        }
        match self.link.poll(&mut self.arbiter, output) {
            Ok(0) => (RiscvUserEvent::NoResponse, 0),
            Ok(len) => {
                self.chunk_in_flight = true;
                (RiscvUserEvent::Response, len)
            }
            Err(error) => self.stop(0x200 | error_code(error)),
        }
    }
}

fn error_code(error: manekey::transport::interconnect::chunk::Error) -> u32 {
    use manekey::transport::interconnect::chunk::Error;
    match error {
        Error::Frame(_) => 1, Error::Malformed => 2, Error::WrongChannel => 3,
        Error::WrongTransfer => 4, Error::WrongDirection => 5, Error::OutOfOrder => 6,
        Error::TooLong => 7, Error::Busy => 8, Error::Stopped => 9, Error::Exhausted => 10,
    }
}
