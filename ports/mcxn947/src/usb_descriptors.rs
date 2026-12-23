use manekey::{
    ctaphid::descriptor::REPORT_DESCRIPTOR,
    frontend::ccid::{CCID_HEADER_LEN, functional_descriptor},
};

const CCID_DESCRIPTOR: [u8; 52] = functional_descriptor((4096 + CCID_HEADER_LEN) as u32);

fn descriptor(kind: u8, index: u8, lang: u16, high_speed: bool, out: &mut [u8]) -> Option<usize> {
    const HID_DESC: [u8; 9] = [
        9,
        0x21,
        0x11,
        1,
        0,
        1,
        0x22,
        REPORT_DESCRIPTOR.len() as u8,
        0,
    ];
    let pid = 0x406au16;
    match (kind, index) {
        (1, 0) => out.get_mut(..18)?.copy_from_slice(&[
            18,
            1,
            0,
            2,
            0,
            0,
            0,
            64,
            0xfe,
            0xca,
            pid as u8,
            (pid >> 8) as u8,
            0,
            1,
            1,
            2,
            0,
            1,
        ]),
        (2 | 7, 0) => {
            let high_speed = high_speed ^ (kind == 7);
            let interval = if high_speed { 6 } else { 4 };
            let bulk_size = if high_speed { [0, 2] } else { [64, 0] };
            let destination = out.get_mut(..118)?;
            destination[..18].copy_from_slice(&[
                9, kind, 118, 0, 2, 1, 0, 0x80, 75, 9, 4, 0, 0, 2, 3, 0, 0, 0,
            ]);
            destination[18..27].copy_from_slice(&HID_DESC);
            destination[27..52].copy_from_slice(&[
                7, 5, 1, 3, 64, 0, interval, 7, 5, 0x81, 3, 64, 0, interval, 9, 4, 1, 0, 2, 0x0b,
                0, 0, 0, 54, 0x21,
            ]);
            destination[52..104].copy_from_slice(&CCID_DESCRIPTOR);
            destination[104..].copy_from_slice(&[
                7,
                5,
                2,
                2,
                bulk_size[0],
                bulk_size[1],
                0,
                7,
                5,
                0x82,
                2,
                bulk_size[0],
                bulk_size[1],
                0,
            ]);
            return Some(118);
        }
        (3, 0) => {
            out.get_mut(..4)?.copy_from_slice(&[4, 3, 9, 4]);
            return Some(4);
        }
        (3, 1 | 2) if lang == 0x0409 => {
            let text: &[u8] = if index == 1 {
                b"ManeKey"
            } else if cfg!(feature = "task") {
                b"ManeKey MCXN947 Task"
            } else if cfg!(feature = "nonsecure-usb") {
                b"ManeKey MCXN947 TrustZone"
            } else if cfg!(feature = "usb-worker-image") {
                b"ManeKey MCXN947 Dual Core"
            } else {
                b"ManeKey MCXN947 Direct"
            };
            let len = 2 + 2 * text.len();
            let string = out.get_mut(..len)?;
            string[0] = len as u8;
            string[1] = 3;
            for (pair, byte) in string[2..].chunks_exact_mut(2).zip(text) {
                pair.copy_from_slice(&[*byte, 0]);
            }
            return Some(len);
        }
        (6, 0) => {
            out.get_mut(..10)?
                .copy_from_slice(&[10, 6, 0, 2, 0, 0, 0, 64, 1, 0]);
            return Some(10);
        }
        (0x21, 0) if lang == 0 => {
            out.get_mut(..HID_DESC.len())?.copy_from_slice(&HID_DESC);
            return Some(HID_DESC.len());
        }
        (0x22, 0) if lang == 0 => {
            out.get_mut(..REPORT_DESCRIPTOR.len())?
                .copy_from_slice(REPORT_DESCRIPTOR);
            return Some(REPORT_DESCRIPTOR.len());
        }
        _ => return None,
    }
    Some(18)
}

#[unsafe(no_mangle)]
extern "C" fn manekey_usb_descriptor(
    kind: u8,
    index: u8,
    lang: u16,
    hs: bool,
    output: *mut u8,
    capacity: u32,
) -> u32 {
    // C provides the exclusive control DMA buffer during a new SETUP packet.
    let output = unsafe { core::slice::from_raw_parts_mut(output, capacity as usize) };
    descriptor(kind, index, lang, hs, output).unwrap_or(0) as u32
}
