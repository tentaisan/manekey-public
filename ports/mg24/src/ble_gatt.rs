
use manekey::transport::ble::{
    CONTROL_POINT_LENGTH_MAX, CONTROL_POINT_LENGTH_MIN, FIDO_CHARACTERISTIC_UUIDS_LE,
    FidoBleProfile,
};

#[repr(C)]
pub struct Attribute {
    uuid: [u8; 16],
    properties: u16,
    security: u16,
    max_length: u16,
    value_type: u8,
    length: usize,
    value: *const u8,
}
#[repr(C)]
pub struct Profile {
    service_uuid: [u8; 2],
    attributes: [Attribute; 4],
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Handles {
    pub service: u16,
    pub attributes: [u16; 4],
}
pub type RegisterFn = unsafe extern "C" fn(*const Profile, *mut Handles, *mut u32) -> u32;

pub fn advertising_data(
    advertisement: &mut [u8],
    scan: &mut [u8],
) -> Result<(usize, usize), manekey::transport::ble::BleFidoError> {
    let profile = FidoBleProfile::manekey();
    Ok((
        profile.encode_legacy_advertising_data(advertisement)?,
        profile.encode_legacy_scan_response(scan)?,
    ))
}







pub unsafe fn register_fido(register: RegisterFn, fragment: usize) -> Result<Handles, (u32, u32)> {
    if !(CONTROL_POINT_LENGTH_MIN..=CONTROL_POINT_LENGTH_MAX).contains(&fragment) {
        return Err((0x21, 0));
    }


    let length = (fragment as u16).to_be_bytes();
    let revision = [FidoBleProfile::manekey().service_revision_bitfield()];
    let attribute = |index, properties, security, value_type, max_length, value: &[u8]| Attribute {
        uuid: FIDO_CHARACTERISTIC_UUIDS_LE[index],
        properties,
        security,
        max_length,
        value_type,
        length: value.len(),
        value: value.as_ptr(),
    };

    let profile = Profile {
        service_uuid: FidoBleProfile::manekey().service_uuid_le(),
        attributes: [
            attribute(0, 0x08, 0x08, 3, fragment as u16, &[]),
            attribute(1, 0x10, 0x40, 2, if cfg!(feature = "composite-mldsa-core") { fragment.max(64) } else { fragment } as u16, &[]),
            attribute(2, 0x02, 0x01, 1, 2, &length),
            attribute(3, 0x0a, 0x09, 1, 1, &revision),
        ],
    };
    let mut handles = Handles::default();
    let mut abort = 0;

    let status = unsafe { register(&profile, &mut handles, &mut abort) };
    if status == 0 && abort == 0 {
        Ok(handles)
    } else {
        Err((status, abort))
    }
}
