
use crate::{ble_event::NormalizedEvent, ble_gatt::Handles, composite_tz_flow::EventReceipt};



#[cfg(all(feature = "composite-tz-ns-local-ble-offline", target_arch = "arm", target_os = "none"))]
#[unsafe(no_mangle)]
pub extern "C" fn manekey_mg24_ble_ui_start() -> u32 { 0 }




#[cfg(all(feature = "composite-tz-ns-local-ble-offline", target_arch = "arm", target_os = "none"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_ble_register_profile(output: *mut Handles) -> u32 {
    use crate::ble_gatt::{Profile, register_fido};
    unsafe extern "C" {
        fn manekey_mg24_gatt_register(profile: *const Profile, output: *mut Handles, abort: *mut u32) -> u32;
    }
    if output.is_null() { return 0x21; }
    match unsafe { register_fido(manekey_mg24_gatt_register, 20) } {
        Ok(handles) => { unsafe { output.write(handles) }; 0 }
        Err((status, _)) => status,
    }
}




#[cfg(all(feature = "composite-tz-ns-local-ble-offline", target_arch = "arm", target_os = "none"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_ble_advertising(
    advertisement: *mut u8, advertisement_length: *mut usize,
    scan: *mut u8, scan_length: *mut usize,
) -> u32 {
    if advertisement.is_null() || advertisement_length.is_null() || scan.is_null() || scan_length.is_null() { return 0x21; }
    match unsafe { crate::ble_gatt::advertising_data(
        core::slice::from_raw_parts_mut(advertisement, 31), core::slice::from_raw_parts_mut(scan, 31),
    ) } {
        Ok((a, s)) => { unsafe { advertisement_length.write(a); scan_length.write(s); } 0 }
        Err(_) => 0x21,
    }
}




pub trait LocalBle {
    type Error;
    fn poll(
        &mut self,
        event: &mut NormalizedEvent,
        payload: &mut [u8; 255],
        handles: &mut Handles,
    ) -> Result<bool, Self::Error>;
    fn complete(&mut self, event: NormalizedEvent, result: EventReceipt) -> Result<(), Self::Error>;
    fn notify(&mut self, bytes: &[u8]) -> Result<bool, Self::Error>;
}



pub struct LocalSdkBle<'a> {
    owner: core::ptr::NonNull<core::ffi::c_void>,
    _exclusive: core::marker::PhantomData<&'a mut core::ffi::c_void>,
}

unsafe extern "C" {
    fn manekey_mg24_tz_ble_source(owner: *mut core::ffi::c_void, event: *mut NormalizedEvent,
        payload: *mut u8, capacity: usize, handles: *mut Handles) -> u32;
    fn manekey_mg24_tz_ble_finish(owner: *mut core::ffi::c_void, event: *const NormalizedEvent,
        result: u32) -> u32;
    fn manekey_mg24_tz_ble_send(owner: *mut core::ffi::c_void, bytes: *const u8, length: usize) -> u32;
}

impl<'a> LocalSdkBle<'a> {



    pub unsafe fn new(owner: *mut core::ffi::c_void) -> Option<Self> {
        Some(Self { owner: core::ptr::NonNull::new(owner)?, _exclusive: core::marker::PhantomData })
    }
}
impl LocalBle for LocalSdkBle<'_> {
    type Error = u32;
    fn poll(&mut self, event: &mut NormalizedEvent, payload: &mut [u8; 255], handles: &mut Handles) -> Result<bool, u32> {
        match unsafe { manekey_mg24_tz_ble_source(self.owner.as_ptr(), event, payload.as_mut_ptr(), payload.len(), handles) } {
            0 | 1 => Ok(false),
            2 => Ok(true),
            code => Err(code),
        }
    }
    fn complete(&mut self, event: NormalizedEvent, result: EventReceipt) -> Result<(), u32> {
        let value = match result { EventReceipt::Accepted => 0, EventReceipt::Rejected => 1, EventReceipt::Handled => 2 };
        match unsafe { manekey_mg24_tz_ble_finish(self.owner.as_ptr(), &event, value) } {
            0 => Ok(()), code => Err(code),
        }
    }
    fn notify(&mut self, bytes: &[u8]) -> Result<bool, u32> {
        match unsafe { manekey_mg24_tz_ble_send(self.owner.as_ptr(), bytes.as_ptr(), bytes.len()) } {
            0 => Ok(true), 1 => Ok(false), code => Err(code),
        }
    }
}
