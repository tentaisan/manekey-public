

use super::{apdu::ApduHandler, chunk_usb_link::ChunkUsbLink, ingress::IngressArbiter};
use crate::{ctaphid::trusted::TrustedBackend, transport::interconnect::chunk::FRAME_MAX};
use zeroize::Zeroize;

pub trait SerialIo {
    fn now_ms(&mut self) -> u64;
    fn read(&mut self) -> Option<u8>;

    fn write(&mut self, frame: &[u8]) -> bool;
}

pub struct ChunkSerial<'a, A> {
    link: ChunkUsbLink<'a, A>,
    output: [u8; FRAME_MAX],
    quarantined: bool,
    last_input: u64,
}

impl<'a, A> ChunkSerial<'a, A> {
    pub fn new(link: ChunkUsbLink<'a, A>) -> Self {
        Self {
            link,
            output: [0; FRAME_MAX],
            quarantined: false,
            last_input: 0,
        }
    }

    pub fn lost<T: TrustedBackend>(&mut self, arbiter: &mut IngressArbiter<T>, now: u64)
    where
        A: ApduHandler<IngressArbiter<T>>,
    {
        self.link.disconnect(arbiter);
        self.output.zeroize();
        self.quarantined = true;
        self.last_input = now;
    }



    #[inline(never)]
    pub fn step<T: TrustedBackend>(
        &mut self,
        arbiter: &mut IngressArbiter<T>,
        io: &mut impl SerialIo,
    ) where
        A: ApduHandler<IngressArbiter<T>>,
    {
        if self.quarantined {
            let now = io.now_ms();
            if io.read().is_some() || now < self.last_input {
                self.last_input = now;
            } else if now - self.last_input >= 200
                && self.link.restart_after_cleanup(arbiter).is_ok()
            {
                self.quarantined = false;
            }
            return;
        }
        if self.link.needs_queue_drain() {
            let mut empty = false;
            for _ in 0..256 {
                if io.read().is_none() {
                    empty = true;
                    break;
                }
            }
            if !empty {
                return;
            }
            self.link.queues_drained();
        }
        if let Some(byte) = io.read() {
            if self.link.receive_byte(arbiter, byte).is_err() {
                self.lost(arbiter, io.now_ms());
                return;
            }
        }
        match self.link.poll(arbiter, &mut self.output) {
            Ok(0) => {}
            Ok(len) if io.write(&self.output[..len]) && self.link.sent().is_ok() => {
                self.output.zeroize();
            }
            _ => self.lost(arbiter, io.now_ms()),
        }
    }
}
