// Modified by ManeKey for product packaging. See the port NOTICE.


mod connection;
mod gap;
mod gatt_traits;
mod replies;
mod types;
#[cfg(feature = "two-connection-states")]
mod rejected_handles;




#[cfg(feature = "two-connection-states")]
static REJECTED_HANDLES: rejected_handles::RejectedHandles = rejected_handles::RejectedHandles::new();

#[cfg(feature = "two-connection-states")]
pub fn rejected_connection_faulted() -> bool {
    REJECTED_HANDLES.faulted()
}

pub use connection::*;
pub use gap::*;
pub use gatt_traits::*;
pub use types::*;

mod common;

#[cfg(feature = "ble-sec")]
pub mod security;




#[cfg(feature = "ble-peripheral")]
pub mod advertisement_builder;
#[cfg(feature = "ble-peripheral")]
pub mod peripheral;




#[cfg(feature = "ble-gatt-server")]
pub mod gatt_server;




use core::mem;

#[cfg(any(feature = "ble-gatt-server", feature = "ble-sec"))]
pub use replies::*;

use crate::{raw, RawError, Softdevice};

pub(crate) unsafe fn on_evt(ble_evt: *const raw::ble_evt_t) {
    trace!("ble evt {:?}", (*ble_evt).header.evt_id as u32);
    #[cfg(all(feature = "two-connection-states", feature = "ble-gatt-server"))]
    if (raw::BLE_GATTS_EVT_BASE..=raw::BLE_GATTS_EVT_LAST).contains(&((*ble_evt).header.evt_id as u32)) {
        let evt = crate::util::get_union_field(ble_evt, &(*ble_evt).evt.gatts_evt);
        if REJECTED_HANDLES.contains(evt.conn_handle) {
            return;
        }
    }
    match (*ble_evt).header.evt_id as u32 {
        raw::BLE_EVT_BASE..=raw::BLE_EVT_LAST => common::on_evt(ble_evt),
        raw::BLE_GAP_EVT_BASE..=raw::BLE_GAP_EVT_LAST => gap::on_evt(ble_evt),


        #[cfg(feature = "ble-gatt-server")]
        raw::BLE_GATTS_EVT_BASE..=raw::BLE_GATTS_EVT_LAST => gatt_server::on_evt(ble_evt),


        _ => {}
    }
}

pub fn get_address(_sd: &Softdevice) -> Address {
    unsafe {
        let mut addr: raw::ble_gap_addr_t = mem::zeroed();
        let ret = raw::sd_ble_gap_addr_get(&mut addr);
        unwrap!(RawError::convert(ret), "sd_ble_gap_addr_get");
        Address::from_raw(addr)
    }
}

pub fn set_address(_sd: &Softdevice, addr: &Address) {
    unsafe {
        let ret = raw::sd_ble_gap_addr_set(addr.as_raw());
        unwrap!(RawError::convert(ret), "sd_ble_gap_addr_set");
    }
}
