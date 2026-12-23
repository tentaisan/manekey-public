
pub use manekey::transport::usb::embassy::privileged_pump::{
    generation, receive, receive_ccid, send, send_ccid, take_abort,
};
ra_hal::bind_interrupts!(pub struct Irqs {
    IEL2 => ra_hal::usb::UsbInterruptHandler<ra_hal::peripherals::USBFS>, PumpWake;
});
pub struct PumpWake;
impl ra_hal::interrupt::typelevel::Handler<ra_hal::interrupt::typelevel::IEL2> for PumpWake {
    unsafe fn on_interrupt() {
        #[cfg(feature = "mpu-card-owner-link-only")]
        cortex_m::peripheral::SCB::set_pendsv();
    }
}
pub fn start(driver: ra_hal::usb::Usbfs<'static, ra_hal::peripherals::USBFS>) {
    start_with_ccid_profile(
        driver,
        "ManeKey RA4M1 MPU HID CCID",
        "ra4m1-fido",
        manekey::frontend::ccid::CCID_RESPONSE_MAX as u32,
    );
}


pub fn start_with_ccid_profile(
    driver: ra_hal::usb::Usbfs<'static, ra_hal::peripherals::USBFS>,
    product: &'static str,
    serial: &'static str,
    ccid_max: u32,
) {
    manekey::transport::usb::embassy::privileged_pump::start_with_ccid_max(
        driver, product, serial, ccid_max,
    );
    configure_bulk_pipes();
}


#[cfg(feature = "mpu-card-owner-link-only")]
pub fn start_with_ccid_handler(
    driver: ra_hal::usb::Usbfs<'static, ra_hal::peripherals::USBFS>,
    product: &'static str,
    serial: &'static str,
    ccid_max: u32,
    handler: &'static mut dyn embassy_usb::Handler,
) {
    manekey::transport::usb::embassy::privileged_pump::start_with_ccid_handler(
        driver, product, serial, ccid_max, handler,
    );
    configure_bulk_pipes();
}

fn configure_bulk_pipes() {
    // RA HAL 0.3.1 multi-packet bulk needs single buffering, as in the normal profile.
    let r = ra_hal::pac::USBFS;
    for pipe in 1..=9 {
        r.pipesel()
            .modify(|v| v.set_pipesel(ra_hal::pac::usbfs::vals::Pipesel::from_bits(pipe)));
        if r.pipecfg().read().type_() == ra_hal::pac::usbfs::vals::Type::_01 {
            r.pipecfg().modify(|v| v.set_dblb(false));
        }
    }
    r.pipesel()
        .modify(|v| v.set_pipesel(ra_hal::pac::usbfs::vals::Pipesel::from_bits(0)));
}
#[cortex_m_rt::exception]
fn PendSV() {
    manekey::transport::usb::embassy::privileged_pump::pump();
    #[cfg(feature = "mpu-card-mailbox-link-only")]
    crate::card_mailbox_usb_events();
}
