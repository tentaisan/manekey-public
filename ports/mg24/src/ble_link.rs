
use crate::{ble_event::NormalizedEvent, ble_gatt::Handles};
use manekey::transport::ble::boundary_slots::{BleBoundarySlots, BlePacket};


pub const OPENED: u32 = 0x000600a0;
pub const CLOSED: u32 = 0x010600a0;
pub const PARAMETERS: u32 = 0x020600a0;
pub const WRITE: u32 = 0x020a00a0;
pub const STATUS: u32 = 0x030a00a0;
pub const BONDING_FAILED: u32 = 0x040f00a0;
pub const MTU_EXCHANGED: u32 = 0x000900a0;

#[derive(Debug, PartialEq, Eq)]
pub enum Delivery {
    Ignored,
    StateChanged,
    WriteAccepted,
    Rejected,
}

pub struct Link<const RX: usize, const TX: usize> {
    connection: Option<u8>,
    encrypted: bool,
    subscribed: bool,
    notification_len: usize,
    slots: BleBoundarySlots<RX, TX>,
}

impl<const RX: usize, const TX: usize> Link<RX, TX> {

    pub fn event(&mut self, event: NormalizedEvent, payload: &[u8], handles: Handles) -> Delivery {
        if event.reserved != [0; 2] || event.length as usize != payload.len() {
            return Delivery::Rejected;
        }
        if event.id != WRITE && !payload.is_empty() {
            return Delivery::Rejected;
        }
        let changed = match event.id {
            OPENED => {
                self.open(event.connection);
                true
            }
            CLOSED | BONDING_FAILED => self.close(event.connection),
            PARAMETERS => self.security(event.connection, event.opcode),
            MTU_EXCHANGED => self.mtu(event.connection, event.reason),
            STATUS
                if handles.attributes[1] != 0
                    && event.attribute == handles.attributes[1]
                    && event.opcode == 1 =>
            {
                self.subscription(event.connection, event.offset)
            }
            WRITE => {

                return if handles.attributes[0] != 0
                    && event.attribute == handles.attributes[0]
                    && event.opcode == 0x12
                    && self.receive_write(event.connection, event.offset, payload)
                {
                    Delivery::WriteAccepted
                } else {
                    Delivery::Rejected
                };
            }
            _ => return Delivery::Ignored,
        };
        if changed {
            Delivery::StateChanged
        } else {
            Delivery::Rejected
        }
    }

    pub const fn new() -> Self {
        Self {
            connection: None,
            encrypted: false,
            subscribed: false,
            notification_len: 20,
            slots: BleBoundarySlots::new(),
        }
    }

    pub fn open(&mut self, connection: u8) {
        self.connection = Some(connection);
        self.encrypted = false;
        self.subscribed = false;
        self.notification_len = 20;
        self.slots.reset(false);
    }

    pub fn close(&mut self, connection: u8) -> bool {
        if self.connection != Some(connection) {
            return false;
        }
        self.connection = None;
        self.encrypted = false;
        self.subscribed = false;
        self.notification_len = 20;
        self.slots.reset(false);
        true
    }



    pub fn security(&mut self, connection: u8, mode: u8) -> bool {
        if self.connection != Some(connection) {
            return false;
        }
        let encrypted = matches!(mode, 1..=3);
        if self.encrypted != encrypted {
            self.encrypted = encrypted;
            self.slots.reset(self.encrypted && self.subscribed);
        }
        true
    }


    pub fn subscription(&mut self, connection: u8, flags: u16) -> bool {
        if self.connection != Some(connection) {
            return false;
        }

        let subscribed = flags == 1;
        if self.subscribed != subscribed {
            self.subscribed = subscribed;
            self.slots.reset(self.encrypted && self.subscribed);
        }
        true
    }

    pub fn receive_write(&mut self, connection: u8, offset: u16, bytes: &[u8]) -> bool {
        self.connection == Some(connection)
            && self.encrypted
            && self.subscribed
            && offset == 0
            && self.slots.push_received(bytes)
    }

    pub fn generation(&self) -> u32 {
        self.slots.generation()
    }

    fn mtu(&mut self, connection: u8, mtu: u16) -> bool {
        if self.connection != Some(connection) || !(23..=250).contains(&mtu) {
            return false;
        }
        let limit = usize::from(mtu - 3).min(64);
        if limit != self.notification_len {
            self.notification_len = limit;
            self.slots.reset(self.encrypted && self.subscribed);
        }
        true
    }

    pub fn notification_len(&self) -> usize {
        self.notification_len
    }

    pub fn receive(&mut self, generation: u32) -> Option<BlePacket> {
        self.slots.receive(generation)
    }
    pub fn peek_received(&self, generation: u32) -> Option<&BlePacket> {
        self.slots.peek_received(generation)
    }

    pub fn send(&mut self, generation: u32, packet: BlePacket) -> bool {
        self.connection.is_some()
            && self.encrypted
            && self.subscribed
            && self.slots.send(generation, packet)
    }

    pub fn next_notification(&mut self) -> Option<BlePacket> {
        self.slots.next_notification()
    }
}
