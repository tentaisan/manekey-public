
use crate::{
    composite_maintenance::Shared,
    composite_setup_frame::{Outcome, SetupFrame},
};
use embassy_sync::blocking_mutex::raw::RawMutex;
use zeroize::Zeroize;


pub const SHORT_STATUS_REQUEST: u8 = 0x80;

pub struct SetupSerial {
    frame: SetupFrame,
    report: [u8; 64],
    received: usize,
}

impl SetupSerial {
    pub fn new() -> Self {
        Self {
            frame: SetupFrame::new(),
            report: [0; 64],
            received: 0,
        }
    }


    pub fn is_incomplete(&self) -> bool {
        self.received != 0 || self.frame.is_assembling()
    }



    pub fn push_with_short_status<M: RawMutex>(
        &mut self, queue: &Shared<M>, byte: u8,
    ) -> Option<[u8; 64]> {
        if byte == SHORT_STATUS_REQUEST && !self.is_incomplete() {
            let (status, busy) = queue.composite_setup_status();
            let mut response = [0u8; 64];
            response[..2].copy_from_slice(b"MS");
            response[2] = 5;
            response[3] = status as u8;
            response[4] = u8::from(busy);
            Some(response)
        } else {
            self.push(queue, byte)
        }
    }



    pub fn push<M: RawMutex>(&mut self, queue: &Shared<M>, byte: u8) -> Option<[u8; 64]> {
        self.report[self.received] = byte;
        self.received += 1;
        if self.received != self.report.len() {
            return None;
        }
        self.received = 0;
        let outcome = self.frame.push_report(queue, &mut self.report);
        let mut response = [0u8; 64];
        response[..2].copy_from_slice(b"MS");
        response[2] = match outcome {
            Outcome::Pending => 0,
            Outcome::Accepted => 1,
            Outcome::Rejected => 2,
            Outcome::Cancelled => 3,
            Outcome::Finish => 4,
            Outcome::Status { status, busy, .. } => {
                response[3] = status;
                response[4] = u8::from(busy);
                5
            }
        };
        Some(response)
    }


    pub fn timeout<M: RawMutex>(&mut self, queue: &Shared<M>) {
        self.report.zeroize();
        if self.received != 0 {
            self.frame.disconnect(queue);
        } else {
            self.frame.abandon();
        }
        self.received = 0;
    }

    pub fn disconnect<M: RawMutex>(&mut self, queue: &Shared<M>) {
        self.report.zeroize();
        self.received = 0;
        self.frame.disconnect(queue);
    }
}

impl Drop for SetupSerial {
    fn drop(&mut self) {
        self.report.zeroize();
    }
}
