

pub(crate) fn wait_until_idle(
    mut idle: impl FnMut() -> bool,
    mut expired: impl FnMut() -> bool,
) -> bool {
    loop {
        if idle() {
            return true;
        }
        if expired() {
            return false;
        }
        core::hint::spin_loop();
    }
}
