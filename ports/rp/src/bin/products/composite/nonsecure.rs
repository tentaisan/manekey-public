
#![no_std]
#![no_main]
#[cfg(all(
    feature = "rp-composite-tz-nonsecure-timer1",
    feature = "trustzone-nonsecure-image"
))]
compile_error!("TIMER1 profile requires the dedicated Embassy time driver");
#[cfg(all(
    feature = "rp-composite-tz-nonsecure-ble",
    feature = "pico-ble-bond-flash"
))]
compile_error!("Non-secure BLE must use the Secure bond gateway, not direct flash");
use core::{cell::RefCell, sync::atomic::AtomicBool};
use defmt_rtt as _;
use embassy_rp::{bind_interrupts, peripherals, usb::InterruptHandler};
use embassy_sync::blocking_mutex::{Mutex, raw::NoopRawMutex};
use manekey::boundary::arm_gateway::{
    ArmApduGateway, ArmApduWorkspace, ArmGatewaySharedBuffers, ArmSharedGatewayBackend,
    ArmSharedServiceGateway,
};
use manekey_platform_support::composite_maintenance::{ManagementTransport, RemoteManagement};
use manekey_rp::platform::rp2350::nonsecure_usb_clock;
use panic_probe as _;
use static_cell::StaticCell;











#[cfg(feature = "rp-composite-tz-nonsecure-ble")]
mod ble_ingress;
#[cfg(feature = "rp-composite-tz-nonsecure-ble")]
mod nonsecure_ble;
mod usb;
#[cfg(feature = "rp-composite-tz-nonsecure-ble")]
include!("../trustzone/tz_nonsecure_pre_init.rs");
const USB_PRODUCT: &str = "ManeKey Pico 2 Composite TZ";
static AP_BUSY: AtomicBool = AtomicBool::new(false);
static FIDO_BUSY: AtomicBool = AtomicBool::new(false);
type UsbBackend = ArmSharedGatewayBackend<'static>;
type UsbApduBackend = ArmApduGateway<'static>;
type Management = RemoteManagement<ManagementGateway>;
type UsbManagement = &'static Management;
static MANAGEMENT_PTR: core::sync::atomic::AtomicPtr<Management> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

bind_interrupts!(struct Irqs {
    USBCTRL_IRQ => InterruptHandler<peripherals::USB>;
    #[cfg(feature = "rp-composite-tz-nonsecure-ble")]
    PIO0_IRQ_0 => embassy_rp::pio::InterruptHandler<peripherals::PIO0>;
});
#[unsafe(no_mangle)]
unsafe extern "C" fn TIMER1_IRQ_0() {
    nonsecure_usb_clock::on_interrupt();
}
fn now() -> u32 {
    nonsecure_usb_clock::now_ms()
}
async fn usb_delay(millis: u64) {
    nonsecure_usb_clock::delay(millis).await;


}

fn usb_backend() -> UsbBackend {
    static WORKSPACE: StaticCell<ArmGatewaySharedBuffers> = StaticCell::new();
    // Dedicated entry and exclusive workspace in the NS linker region.
    unsafe { UsbBackend::new(0x100f_f001, WORKSPACE.init(ArmGatewaySharedBuffers::new())) }
}
fn usb_apdu_backend() -> UsbApduBackend {
    static WORKSPACE: StaticCell<ArmApduWorkspace> = StaticCell::new();
    unsafe { UsbApduBackend::new(0x100f_f021, WORKSPACE.init(ArmApduWorkspace::new())) }
}

struct ManagementGateway {
    gateway: Mutex<NoopRawMutex, RefCell<ArmSharedServiceGateway<'static>>>,
}
impl ManagementTransport for ManagementGateway {
    fn exchange(&self, input: &[u8]) -> Option<[u8; 2]> {
        let mut output = [0; 2];
        self.gateway
            .lock(|gateway| {
                gateway.borrow_mut().call_with_request(
                    trusted_boundary::operation::COMPOSITE_MANAGEMENT,
                    input,
                    &mut output,
                )
            })
            .then_some(output)
    }
}
fn usb_management() -> UsbManagement {
    static WORKSPACE: StaticCell<ArmGatewaySharedBuffers> = StaticCell::new();
    static MANAGEMENT: StaticCell<Management> = StaticCell::new();
    let management = MANAGEMENT.init(RemoteManagement::new(ManagementGateway {
        gateway: Mutex::new(RefCell::new(unsafe {
            ArmSharedServiceGateway::new(
                0x100f_f041,
                WORKSPACE.init(ArmGatewaySharedBuffers::new()),
            )
        })),
    }));
    MANAGEMENT_PTR.store(management, core::sync::atomic::Ordering::Release);
    management
}
fn usb_management_busy() -> bool {
    let pointer = MANAGEMENT_PTR.load(core::sync::atomic::Ordering::Acquire);
    // Published once from StaticCell before spawning the cooperative ingress tasks.
    unsafe { pointer.as_ref() }.and_then(|client| client.call(&[3])) != Some([1, 0])
}

#[embassy_executor::main]
async fn main(spawner: embassy_executor::Spawner) {




    unsafe { nonsecure_usb_clock::init() };
    #[cfg(feature = "rp-composite-tz-nonsecure-timer1")]
    embassy_time::Timer::after_millis(1).await;
    spawner.spawn(usb::start(unsafe { peripherals::USB::steal() }).unwrap());
    #[cfg(feature = "rp-composite-tz-nonsecure-ble")]
    spawner.spawn(nonsecure_ble::radio_task().unwrap());
    core::future::pending::<()>().await;
}
