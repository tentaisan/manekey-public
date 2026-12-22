use embassy_nrf::uarte;
use manekey::{
    boundary::arm_gateway::{ArmGatewaySharedBuffers, ArmSharedGatewayBackend},
    frontend::{
        ctaphid::CtaphidReportFrontend,
        ingress::{IngressId, IngressKind},
    },
    transport::samd11_bridge::{Samd11CtaphidBridge, Samd11CtaphidBridgeInput},
};
use {defmt_rtt as _, panic_probe as _};

#[cfg(not(any(any()                                     , feature = "nrf54-tz-3ap-ns-core")))]
const NSC_GATEWAY_ADDRESS: u32 = 0x0003_f000;
#[cfg(any(any()                                     , feature = "nrf54-tz-3ap-ns-core"))]
const NSC_GATEWAY_ADDRESS: u32 = 0x0004_f000;
const UART_INGRESS: IngressId = IngressId::new(IngressKind::UsbHid, 0);
const FRAME_CAPACITY: usize = 80;

#[unsafe(link_section = ".nrf54l15_shared")]
#[unsafe(no_mangle)]
#[used]
static mut TZ_UART_SHARED: ArmGatewaySharedBuffers = ArmGatewaySharedBuffers::new();







#[cfg(feature = "nrf54-tz-3ap-ns-core")]
#[unsafe(link_section = ".nrf54l15_shared")]
#[used]
static mut TZ_APDU_BUDGET: manekey::boundary::arm_apdu_gateway::ArmApduWorkspaceSized<
    { nrf54l15::tz_3ap_limits::REQUEST_MAX },
    { nrf54l15::tz_3ap_limits::RESPONSE_MAX },
> = manekey::boundary::arm_apdu_gateway::ArmApduWorkspaceSized::new();

const SHARED_CAPACITY: usize = if cfg!(feature = "nrf54-tz-3ap-ns-core") {
    12288
} else if cfg!(feature = "trustzone-large-layout") {
    8192
} else {
    4096
};
const _: () = assert!(core::mem::size_of::<ArmGatewaySharedBuffers>() <= SHARED_CAPACITY);




#[cfg(feature = "nrf54-tz-3ap-ns-core")]
const _: () = assert!(core::mem::size_of::<ArmGatewaySharedBuffers>()
    + core::mem::size_of::<manekey::boundary::arm_apdu_gateway::ArmApduWorkspaceSized<
        { nrf54l15::tz_3ap_limits::REQUEST_MAX },
        { nrf54l15::tz_3ap_limits::RESPONSE_MAX },
    >>() <= SHARED_CAPACITY);

pub trait LinkObserver {
    fn ready() {}
    fn response_sent() {}
}

impl LinkObserver for () {}

#[cfg(feature = "nrf54-tz-3ap-ns-core")]
#[path = "tz_3ap_ns.rs"]
mod tz_3ap_ns;
#[cfg(feature = "nrf54-tz-3ap-ns-core")]
embassy_nrf::bind_interrupts!(struct CompositeUartIrqs {
    SERIAL21 => embassy_nrf::buffered_uarte::InterruptHandler<embassy_nrf::peripherals::SERIAL21>;
});


#[cfg(not(feature = "nrf54-tz-3ap-ns-core"))]
/// Start once after Secure attribution; exclusively own delegated UART/DMA and shared gateway buffers.
/// UART completion is not peer delivery; this is a virtual HID link, not a USB device driver.
pub fn run<O: LinkObserver>() -> ! {






























    let p = unsafe { embassy_nrf::Peripherals::steal() };
    let mut config = uarte::Config::default();
    config.baudrate = uarte::Baudrate::Baud115200;
    config.parity = uarte::Parity::Excluded;
    let mut uart = uarte::Uarte::new_blocking(p.SERIAL21, p.P2_08, p.P2_07, config);

    let shared = unsafe { &mut *core::ptr::addr_of_mut!(TZ_UART_SHARED) };
    let gateway = unsafe { ArmSharedGatewayBackend::new(NSC_GATEWAY_ADDRESS, shared) };
    let mut arbiter = manekey::frontend::ingress::IngressArbiter::new(gateway);
    let mut reports = CtaphidReportFrontend::new();
    let mut link = Samd11CtaphidBridge::new();
    let mut next_sequence = 0u16;
    let mut received = [0u8; 1];
    let mut output = [0u8; FRAME_CAPACITY];

    O::ready();
    loop {
        if uart.blocking_read(&mut received).is_err() {
            link = Samd11CtaphidBridge::new();
            reports.on_link_lost(&mut arbiter, UART_INGRESS);
            continue;
        }
        match link.push_link_byte(received[0]) {
            Ok(Some(Samd11CtaphidBridgeInput::Report(report))) => {
                reports.handle_report(&mut arbiter, UART_INGRESS, *report);
            }
            Ok(Some(Samd11CtaphidBridgeInput::LinkReset)) => {
                reports.on_link_lost(&mut arbiter, UART_INGRESS);
            }
            Ok(Some(Samd11CtaphidBridgeInput::Poll)) => {
                reports.poll(&mut arbiter, UART_INGRESS);
            }
            Ok(None) | Err(_) => {}
        }

        while let Some(report) = reports.current_report().copied() {
            let result = link
                .encode_report(next_sequence, &report, &mut output)
                .map_err(|_| ())
                .and_then(|len| uart.blocking_write(&output[..len]).map_err(|_| ()));
            if result.is_err() {
                link = Samd11CtaphidBridge::new();
                reports.on_link_lost(&mut arbiter, UART_INGRESS);
                break;
            }
            reports.advance_report();
            next_sequence = next_sequence.wrapping_add(1);
            O::response_sent();
        }
    }
}

#[cfg(feature = "nrf54-tz-3ap-ns-core")]
pub use run_3ap as run;

#[cfg(feature = "nrf54-tz-3ap-ns-core")]
/// Start with the matching Secure 3AP service and exclusive control of the delegated UART and shared buffers.
pub fn run_3ap<O: LinkObserver>() -> ! {
    let p = unsafe { embassy_nrf::Peripherals::steal() };
    let mut config = uarte::Config::default();
    config.baudrate = uarte::Baudrate::Baud115200;
    config.parity = uarte::Parity::Excluded;
    static TX: static_cell::StaticCell<[u8; 256]> = static_cell::StaticCell::new();
    static RX: static_cell::StaticCell<[u8; 1024]> = static_cell::StaticCell::new();
    let uart = embassy_nrf::buffered_uarte::BufferedUarte::new(
        p.SERIAL21, p.P2_08, p.P2_07, CompositeUartIrqs, TX.init([0; 256]), RX.init([0; 1024]), config,
    );
    embassy_nrf::pac::UARTE21_NS.frametimeout().write(|w| w.set_countertop(512));
    tz_3ap_ns::run::<O>(uart)
}
