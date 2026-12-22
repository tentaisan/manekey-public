

use crate::{
    ctaphid::trusted::TrustedBackend,
    frontend::{
        ctaphid::CtaphidReportFrontend,
        ingress::{IngressArbiter, IngressId},
    },
};
use manekey_interconnect::usb_report::{self, Input, MainPeer, REPORT_SIZE};
use zeroize::Zeroize;

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Wire(usb_report::Error),
    QueueFull,
    Stopped,
}



pub struct UsbReportBridge {
    peer: MainPeer,
    hid: CtaphidReportFrontend,
    ingress: IngressId,
    received: [u8; REPORT_SIZE],
    received_pending: bool,
    response_in_flight: bool,
    resetting: bool,
    stopped: bool,
}

impl UsbReportBridge {
    pub const fn new(ingress: IngressId) -> Self {
        Self {
            peer: MainPeer::new(),
            hid: CtaphidReportFrontend::new(),
            ingress,
            received: [0; REPORT_SIZE],
            received_pending: false,
            response_in_flight: false,
            resetting: false,
            stopped: false,
        }
    }

    pub fn receive_byte<T: TrustedBackend>(
        &mut self,
        arbiter: &mut IngressArbiter<T>,
        byte: u8,
    ) -> Result<(), Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        match self.peer.push(byte) {
            Ok(Some(Input::ResetRequired)) => {
                self.hid.on_link_lost(arbiter, self.ingress);
                self.received.zeroize();
                self.received_pending = false;
                self.response_in_flight = false;
                self.resetting = true;
            }
            Ok(Some(Input::Report(report))) => {
                if self.received_pending {
                    self.disconnect(arbiter);
                    return Err(Error::QueueFull);
                }
                self.received.copy_from_slice(report);
                self.received_pending = true;
            }
            Ok(Some(Input::ReportDelivered)) => {
                self.response_in_flight = false;
                self.hid.advance_report();
            }
            Ok(None) => {}
            Err(error) => {
                self.disconnect(arbiter);
                return Err(Error::Wire(error));
            }
        }
        Ok(())
    }




    pub fn poll<T: TrustedBackend>(
        &mut self,
        arbiter: &mut IngressArbiter<T>,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        // An already received CANCEL must win over generating another keepalive.
        // Existing egress still drains before the input can replace it.
        if !self.received_pending || self.resetting || self.stopped {
            self.hid.poll(arbiter, self.ingress);
        }
        if self.stopped {
            return Err(Error::Stopped);
        }
        let result = if self.resetting {
            if arbiter.is_owned_by(self.ingress) {
                return Ok(0);
            }
            self.peer.ack_reset(output).map(|len| {
                self.resetting = false;
                len
            })
        } else if self.received_pending
            && !self.response_in_flight
            && self.hid.current_report().is_none()
        {
            // The private copy is consumed synchronously; no peer borrow crosses
            // the backend call and no new report overwrites queued egress.
            self.hid.handle_report(arbiter, self.ingress, self.received);
            self.received.zeroize();
            self.received_pending = false;
            self.peer.ack_report(output)
        } else if !self.response_in_flight {
            match self.hid.current_report() {
                Some(report) => self.peer.encode_report(report, output).map(|len| {
                    self.response_in_flight = true;
                    len
                }),
                None => return Ok(0),
            }
        } else {
            return Ok(0);
        };
        match result {
            Ok(len) => Ok(len),
            Err(error) => {
                self.disconnect(arbiter);
                Err(Error::Wire(error))
            }
        }
    }

    pub fn waiting_for_link(&self) -> bool {
        self.response_in_flight || self.received_pending || self.peer.is_receiving()
    }

    pub fn disconnect<T: TrustedBackend>(&mut self, arbiter: &mut IngressArbiter<T>) {
        self.peer.disconnect();
        self.hid.on_link_lost(arbiter, self.ingress);
        self.received.zeroize();
        self.received_pending = false;
        self.response_in_flight = false;
        self.resetting = false;
        self.stopped = true;
    }


    pub fn reconnect_after_drain<T: TrustedBackend>(
        &mut self,
        arbiter: &mut IngressArbiter<T>,
    ) -> bool {
        if !self.stopped {
            return false;
        }
        self.hid.poll(arbiter, self.ingress);
        if arbiter.is_owned_by(self.ingress) {
            return false;
        }
        self.peer.reconnect();
        self.stopped = false;
        true
    }
}
