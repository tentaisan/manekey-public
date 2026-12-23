

use crate::composite_maintenance::Shared;
use embassy_sync::blocking_mutex::raw::RawMutex;
use zeroize::{Zeroize, Zeroizing};

const MAX: usize = 304;

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Pending,
    Accepted,
    Rejected,
    Cancelled,
    Finish,
    Status {
        status: u8,
        busy: bool,
        ticket: Option<manekey::authorization::request_queue::Ticket>,
    },
}




pub struct FinishGuard<T> {
    reported: Option<(u32, u32, T)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FinishDecision {
    Reject,
    Defer,
    Proceed,
}

impl<T: Copy + Eq> FinishGuard<T> {
    pub const fn new() -> Self {
        Self { reported: None }
    }

    pub fn clear(&mut self) {
        self.reported = None;
    }

    pub fn report(&mut self, pump_generation: u32, endpoint_generation: u32, ticket: Option<T>) {
        self.reported = ticket.map(|ticket| (pump_generation, endpoint_generation, ticket));
    }

    pub fn matches(
        &self,
        pump_generation: u32,
        endpoint_generation: u32,
        ticket: Option<T>,
    ) -> bool {
        ticket.is_some_and(|ticket| {
            self.reported == Some((pump_generation, endpoint_generation, ticket))
        })
    }



    pub fn decide(
        &self,
        pump_generation: u32,
        endpoint_generation: u32,
        ticket: Option<T>,
        qualified: bool,
        output_idle: bool,
    ) -> FinishDecision {
        if !qualified || !self.matches(pump_generation, endpoint_generation, ticket) {
            FinishDecision::Reject
        } else if !output_idle {
            FinishDecision::Defer
        } else {
            FinishDecision::Proceed
        }
    }
}

impl<T: Copy + Eq> Default for FinishGuard<T> {
    fn default() -> Self {
        Self::new()
    }
}

pub struct SetupFrame {
    bytes: Zeroizing<[u8; MAX]>,
    expected: usize,
    received: usize,
}

impl SetupFrame {
    pub fn new() -> Self {
        Self {
            bytes: Zeroizing::new([0; MAX]),
            expected: 0,
            received: 0,
        }
    }

    fn clear(&mut self) {
        self.bytes.zeroize();
        self.expected = 0;
        self.received = 0;
    }

    pub fn disconnect<M: RawMutex>(&mut self, shared: &Shared<M>) {
        self.clear();
        shared.cancel();
    }


    pub fn abandon(&mut self) {
        self.clear();
    }

    pub fn is_assembling(&self) -> bool {
        self.expected != 0
    }




    pub fn push_report<M: RawMutex>(
        &mut self,
        shared: &Shared<M>,
        report: &mut [u8; 64],
    ) -> Outcome {
        let length = usize::from(report[0]);
        let result =
            if length == 0 || length > 63 || report[1 + length..].iter().any(|byte| *byte != 0) {
                self.clear();
                Outcome::Rejected
            } else {
                self.push(shared, &mut report[1..1 + length])
            };
        report.zeroize();
        result
    }



    pub fn push<M: RawMutex>(&mut self, shared: &Shared<M>, frame: &mut [u8]) -> Outcome {
        let result = match frame {
            [0, lo, hi] if self.expected == 0 => {
                let length = usize::from(u16::from_le_bytes([*lo, *hi]));
                if (64..=MAX).contains(&length) {
                    self.expected = length;
                    Outcome::Pending
                } else {
                    Outcome::Rejected
                }
            }
            [1, data @ ..]
                if self.expected != 0
                    && !data.is_empty()
                    && data.len() <= self.expected - self.received =>
            {
                let end = self.received + data.len();
                self.bytes[self.received..end].copy_from_slice(data);
                self.received = end;
                Outcome::Pending
            }
            [2] if self.expected != 0 && self.received == self.expected => {
                let pw1 = usize::from(self.bytes[48]);
                let pw3 = usize::from(self.bytes[49]);
                if !(6..=127).contains(&pw1)
                    || !(8..=127).contains(&pw3)
                    || 50 + pw1 + pw3 != self.expected
                {
                    Outcome::Rejected
                } else {
                    let piv: &[u8; 48] = self.bytes[..48].try_into().unwrap();
                    if shared.enqueue_composite_setup(
                        piv,
                        &self.bytes[50..50 + pw1],
                        &self.bytes[50 + pw1..self.expected],
                    ) {
                        Outcome::Accepted
                    } else {
                        Outcome::Rejected
                    }
                }
            }
            [3] => {
                shared.cancel();
                Outcome::Cancelled
            }
            [4] if self.expected == 0 => {
                let (status, busy, ticket) = shared.composite_setup_observation();
                Outcome::Status {
                    status: status as u8,
                    busy,
                    ticket,
                }
            }
            [5] if self.expected == 0 => Outcome::Finish,
            _ => Outcome::Rejected,
        };
        frame.zeroize();
        if result != Outcome::Pending {
            self.clear();
        }
        result
    }
}

impl Default for SetupFrame {
    fn default() -> Self {
        Self::new()
    }
}
