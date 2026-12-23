



pub const fn rp2040_abort_qualified(chip_id: u32) -> bool {
    let manufacturer = chip_id & 0x0fff;
    let part = (chip_id >> 12) & 0xffff;
    let revision = (chip_id >> 28) & 0x0f;
    manufacturer == 0x927 && part == 2 && revision == 2
}



pub(super) const fn valid_single_buffer_offset(offset: usize) -> bool {
    offset >= 0x180 && offset <= 0xfc0 && offset % 64 == 0
}



#[cfg(all(target_arch = "arm", target_os = "none"))]
pub fn current_rp2040_abort_qualified() -> bool {
    rp2040_abort_qualified(rp_pac::SYSINFO.chip_id().read().0)
}

#[cfg(all(target_arch = "arm", target_os = "none"))]
fn current_abort_qualified() -> bool {
    #[cfg(feature = "chip-rp2040")]
    {
        current_rp2040_abort_qualified()
    }
    // RP2350 datasheet section 12.7 defines EP_ABORT and EP_ABORT_DONE.
    // Runtime USB/reset concurrency and physical behavior remain unqualified.
    #[cfg(feature = "chip-rp235xa")]
    {
        true
    }
}

fn request_abort_checked(
    qualified: bool,
    endpoint: usize,
    poll_limit: usize,
    mut pending: impl FnMut() -> bool,
    mut done: impl FnMut() -> bool,
    mut request: impl FnMut(),
) -> bool {
    if !qualified || !(1..16).contains(&endpoint) || poll_limit == 0 || pending() || done() {
        return false;
    }
    request();
    (0..poll_limit).any(|_| done())
}










#[cfg(all(target_arch = "arm", target_os = "none"))]
pub unsafe fn request_out_abort(endpoint: usize, poll_limit: usize) -> bool {
    request_abort_checked(
        current_abort_qualified(),
        endpoint,
        poll_limit,
        || rp_pac::USB.ep_abort().read().ep_out(endpoint),
        || rp_pac::USB.ep_abort_done().read().ep_out(endpoint),
        || {
            rp_pac::USB
                .ep_abort()
                .modify(|reg| reg.set_ep_out(endpoint, true))
        },
    )
}










#[cfg(all(target_arch = "arm", target_os = "none"))]
pub unsafe fn quarantine_out(endpoint: usize, expected_offset: usize, poll_limit: usize) -> bool {
    if !(1..16).contains(&endpoint) || !valid_single_buffer_offset(expected_offset) {
        return false;
    }
    let ctrl = rp_pac::USB_DPRAM.ep_out_control(endpoint - 1).read();
    if !ctrl.enable()
        || ctrl.double_buffered()
        || usize::from(ctrl.buffer_address()) != expected_offset
    {
        return false;
    }
    if !unsafe { request_out_abort(endpoint, poll_limit) } {
        return false;
    }
    rp_pac::USB_DPRAM
        .ep_out_control(endpoint - 1)
        .modify(|reg| reg.set_enable(false));
    rp_pac::USB_DPRAM
        .ep_out_buffer_control(endpoint)
        .write(|reg| reg.0 = 0);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    let buffer = unsafe {
        (rp_pac::USB_DPRAM.as_ptr() as *mut u8)
            .add(expected_offset)
            .cast::<u32>()
    };
    for word in 0..16 {
        unsafe { buffer.add(word).write_volatile(0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    true
}
