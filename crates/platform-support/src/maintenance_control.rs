
use super::composite_maintenance::ManagementFrontend;
use zeroize::Zeroize;

#[derive(Clone, Copy)]
pub struct Request {
    pub code: u8,
    pub value: u16,
    pub index: u16,
    pub length: u16,
}


pub fn control_out(
    frontend: &impl ManagementFrontend,
    request: Request,
    data: &[u8],
) -> Option<bool> {
    if request.index != 0 {
        return None;
    }
    Some(match request.code {
        // Composite setup carries multiple secrets. The generic control
        // transport cannot guarantee that its shared buffer or trace is wiped.
        0x50 if request.value == 0x0301 => false,
        0x50 if usize::from(request.length) == data.len() => frontend.enqueue(request.value, data),
        0x52 if request.value == 1 && request.length == 0 && data.is_empty() => {
            frontend.cancel();
            true
        }
        0x50 | 0x52 => false,
        _ => return None,
    })
}


pub fn control_in(
    frontend: &impl ManagementFrontend,
    request: Request,
    output: &mut [u8],
) -> Option<bool> {
    if request.index != 0 || request.code != 0x51 {
        return None;
    }
    output.zeroize();
    if request.length != 2 || output.len() < 2 {
        return Some(false);
    }
    let Some(status) = frontend.status(request.value) else {
        return Some(false);
    };
    output[0] = 1;
    output[1] = status as u8;
    Some(true)
}
