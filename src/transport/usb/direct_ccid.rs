





use crate::frontend::ccid::CcidTransferWait;
use crate::transport::usb::exchange::{Ticket, UsbExchange};

pub struct DirectCcidLink<const N: usize> {
    pub exchange: UsbExchange<N>,
    pub running: Option<Ticket>,
    pub wait: Option<CcidTransferWait>,
    pub active: bool,
    pub reset: bool,
    pub control: Option<(u8, u8)>,
    pub control_event: Option<(u8, u8)>,
    pub bulk_event: Option<(u8, u8)>,
    pub generation: u32,
    pub clear_assembly: bool,
    pub ap_pending: bool,
}

impl<const N: usize> Default for DirectCcidLink<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> DirectCcidLink<N> {
    pub const fn new() -> Self {
        Self {
            exchange: UsbExchange::new(),
            running: None,
            wait: None,
            active: false,
            reset: false,
            control: None,
            control_event: None,
            bulk_event: None,
            generation: 0,
            clear_assembly: false,
            ap_pending: false,
        }
    }

    pub fn busy(&self) -> bool {
        self.ap_pending
            || self.exchange.is_busy()
            || self.reset
            || self.control_event.is_some()
            || self.bulk_event.is_some()
    }

    pub fn reset(&mut self, generation: u32) {
        self.clear_assembly = true;
        self.exchange.invalidate();
        self.wait = None;
        self.active = false;
        self.reset = true;
        self.control = None;
        self.control_event = None;
        self.bulk_event = None;
        self.generation = generation;
    }

    pub fn abort(&mut self, pair: (u8, u8)) {
        self.clear_assembly = true;
        self.exchange.invalidate();
        self.wait = None;
        if self.control_event.is_some() || self.bulk_event.is_some() {
            self.reset = true;
            self.active = false;
            self.control = None;
            self.control_event = None;
            self.bulk_event = None;
        } else {
            self.control = Some(pair);
            self.control_event = Some(pair);
        }
    }


    pub fn begin_commit(&mut self) -> bool {
        self.running
            .is_some_and(|ticket| self.exchange.begin_commit(ticket))
    }
}
