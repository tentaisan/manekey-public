
#![no_std]
#![no_main]

use esp_backtrace as _;
use esp_hal::{
    clock::CpuClock,
    main,
    rng::TrngSource,
    uart::{Config, Uart},
};
#[cfg(not(feature = "status-led-gpio8"))]
use esp8684::fido::build_internal_dispatcher_from_shared_flash_boot;
use esp8684::{
    StatusObserver,
    fido::EspSharedTrustedDispatcher,
    storage::{SharedEspFlash, new_shared_esp_flash},
};
use manekey::{
    crypto_service::aes::SoftwareAes256Block,
    frontend::{
        ingress::IngressArbiter,
        internal::{InterconnectCtap2Frontend, InterconnectCtap2Outcome},
    },
    transport::interconnect::{HEADER_LEN, TRAILER_LEN},
};
use static_cell::StaticCell;

const REQUEST: usize = 1024 + HEADER_LEN + TRAILER_LEN;
const RESPONSE: usize = 4096 + HEADER_LEN + TRAILER_LEN;
static FLASH: StaticCell<SharedEspFlash<'static>> = StaticCell::new();
static ARBITER: StaticCell<IngressArbiter<EspSharedTrustedDispatcher<StatusObserver>>> =
    StaticCell::new();
static FRONTEND: StaticCell<InterconnectCtap2Frontend<REQUEST>> = StaticCell::new();
static OUTPUT: StaticCell<[u8; RESPONSE]> = StaticCell::new();

esp_bootloader_esp_idf::esp_app_desc!();

#[main]
fn main() -> ! {
    let p = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));

    let mut uart = Uart::new(p.UART0, Config::default().with_baudrate(115_200))
        .expect("COM UART0")
        .with_tx(p.GPIO20)
        .with_rx(p.GPIO19);
    let _source = TrngSource::new(p.RNG, p.ADC1);
    let flash = FLASH.init(new_shared_esp_flash(p.FLASH));
    #[cfg(feature = "status-led-gpio8")]
    let dispatcher = esp8684::fido::build_boot_dispatcher_with_observer(
        flash,
        p.GPIO9,
        p.SHA,
        SoftwareAes256Block,
        &[],
        StatusObserver::new(p.GPIO8),
    );
    #[cfg(not(feature = "status-led-gpio8"))]
    let dispatcher = build_internal_dispatcher_from_shared_flash_boot(
        flash,
        p.GPIO9,
        p.SHA,
        SoftwareAes256Block,
    );
    let arbiter = ARBITER.init(IngressArbiter::new(dispatcher));
    let frontend = FRONTEND.init(InterconnectCtap2Frontend::new(0));
    let output = OUTPUT.init([0; RESPONSE]);
    esp_println::println!(
        "ESP8684 managed Direct UART ready; BOOT9; portable AES; startup log ends here"
    );
    let mut byte = [0u8; 1];
    loop {
        frontend.poll_cancel(arbiter);
        if uart.read(&mut byte).is_err() {
            continue;
        }
        if let Ok(Some(InterconnectCtap2Outcome::Response { len })) =
            frontend.push_byte(arbiter, byte[0], output)
        {
            let mut sent = 0;
            while sent < len {
                match uart.write(&output[sent..len]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => sent += n,
                }
            }
            if sent == len {
                let _ = uart.flush();
            }
        }
    }
}
