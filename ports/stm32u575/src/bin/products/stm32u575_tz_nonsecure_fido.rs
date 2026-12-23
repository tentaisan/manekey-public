#![no_std]
#![no_main]


use manekey::boundary::arm_gateway::{ArmGatewaySharedBuffers, ArmSharedGatewayBackend};
use manekey_stm32u575::trustzone;

const _: () = assert!(manekey::security::TRUSTED_RESPONSE_MAX == 4096);
const _: () = assert!(manekey::ctaphid::trusted::TRUSTED_RESPONSE_MAX == 4096);

#[unsafe(link_section = ".tz_shared")]
static mut SHARED: ArmGatewaySharedBuffers = ArmGatewaySharedBuffers::new();
#[cfg(feature = "composite-frontend-runtime-candidate")]
#[used]
#[unsafe(no_mangle)]
pub static U575_COMPOSITE_FRONTEND_REQUIRES_APDU_GATEWAY: u8 = 0;
#[cfg(feature = "composite-frontend-runtime-candidate")]
type ProductBackend =
    manekey::frontend::ingress::external_apdu::FidoGate<'static, ArmSharedGatewayBackend<'static>>;
#[cfg(feature = "composite-frontend-runtime-candidate")]
type ProductApdu = manekey::frontend::apdu_router::ApduRouter<
    manekey::frontend::fido_apdu::FidoApduFrontend,
    manekey::frontend::ingress::external_apdu::ExternalApdu<
        manekey::boundary::arm_gateway::ArmApduGateway<'static>,
        4096,
    >,
>;
#[cfg(not(feature = "composite-frontend-runtime-candidate"))]
type ProductBackend = ArmSharedGatewayBackend<'static>;
#[cfg(feature = "composite-worker-frontend-candidate")]
static USB_EXECUTOR: embassy_executor::InterruptExecutor =
    embassy_executor::InterruptExecutor::new();
#[cfg(feature = "composite-worker-frontend-candidate")]
use embassy_stm32::pac::interrupt;
#[cfg(feature = "composite-worker-frontend-candidate")]
type ProductMutex = embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
#[cfg(not(feature = "composite-worker-frontend-candidate"))]
type ProductMutex = embassy_sync::blocking_mutex::raw::NoopRawMutex;
#[cfg(feature = "composite-worker-frontend-candidate")]
#[embassy_stm32::pac::interrupt]
fn TIM7() {
    unsafe { USB_EXECUTOR.on_interrupt() }
}
#[cfg(feature = "composite-worker-frontend-candidate")]
#[used]
#[unsafe(no_mangle)]
pub static U575_COMPOSITE_FRONTEND_REQUIRES_WORKER: u8 = 0;
#[cfg(feature = "composite-management-frontend-candidate")]
#[used]
#[unsafe(no_mangle)]
pub static U575_COMPOSITE_FRONTEND_REQUIRES_MANAGEMENT: u8 = 0;
#[cfg(feature = "composite-management-frontend-candidate")]
struct SetupManagement {
    gateway: embassy_sync::blocking_mutex::Mutex<
        embassy_sync::blocking_mutex::raw::NoopRawMutex,
        core::cell::RefCell<
            manekey::boundary::arm_gateway::ArmCompactServiceGateway<'static, 259, 2>,
        >,
    >,
    cancel_pending: core::cell::Cell<bool>,
}
#[cfg(feature = "composite-management-frontend-candidate")]
impl SetupManagement {
    fn raw_call(&self, input: &[u8]) -> Option<[u8; 2]> {
        let mut response = [0; 2];
        self.gateway
            .lock(|gateway| {
                gateway.borrow_mut().call_with_request(
                    manekey::security::trusted_operation::COMPOSITE_MANAGEMENT,
                    input,
                    &mut response,
                )
            })
            .then_some(response)
    }
    fn call(&self, input: &[u8]) -> Option<[u8; 2]> {
        if self.cancel_pending.get() {
            if self.raw_call(&[1]) != Some([1, 0]) {
                return None;
            }
            self.cancel_pending.set(false);
        }
        self.raw_call(input)
    }
}
#[cfg(feature = "composite-management-frontend-candidate")]
impl manekey_platform_support::composite_maintenance::ManagementFrontend for SetupManagement {
    fn enqueue(&self, operation: u16, data: &[u8]) -> bool {
        if data.len() > 256 {
            return false;
        }
        let mut request = zeroize::Zeroizing::new([0u8; 259]);
        request[1..3].copy_from_slice(&operation.to_le_bytes());
        request[3..3 + data.len()].copy_from_slice(data);
        self.call(&request[..3 + data.len()]) == Some([1, 0])
    }
    fn cancel(&self) {
        self.cancel_pending.set(true);
        if self.raw_call(&[1]) == Some([1, 0]) {
            self.cancel_pending.set(false);
        }
    }
    fn status(&self, owner: u16) -> Option<manekey::authorization::request_queue::Status> {
        use manekey::authorization::request_queue::Status;
        let reply = self.call(&[2, u8::try_from(owner).ok()?])?;
        if reply[0] != 1 {
            return None;
        }
        Some(match reply[1] {
            0 => Status::Idle,
            1 => Status::Queued,
            2 => Status::AwaitingConfirmation,
            3 => Status::Success,
            4 => Status::Denied,
            5 => Status::Failed,
            _ => return None,
        })
    }
}
#[cfg(feature = "composite-worker-frontend-candidate")]
#[used]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".tz_shared")]
static mut SHARED_MANAGEMENT_CANDIDATE: manekey::boundary::arm_gateway::ArmCompactServiceWorkspace<
    259,
    2,
> = manekey::boundary::arm_gateway::ArmCompactServiceWorkspace::new();
#[cfg(feature = "composite-worker-frontend-candidate")]
const _: () = assert!(
    core::mem::size_of::<manekey::boundary::arm_gateway::ArmCompactServiceWorkspace<259, 2>>()
        == 288
);

#[cfg(feature = "composite-shared-candidate")]
#[used]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".tz_shared")]
static mut SHARED_APDU_CANDIDATE: manekey::boundary::arm_gateway::ArmApduWorkspace =
    manekey::boundary::arm_gateway::ArmApduWorkspace::new();


#[cfg(all(
    feature = "composite-frontend-link-fixture",
    not(feature = "composite-worker-frontend-candidate")
))]
#[inline(never)]
fn link_frontend_fixture(
    fido: ArmSharedGatewayBackend<'static>,
    apdu: manekey::boundary::arm_gateway::ArmApduGateway<'static>,
) {
    use core::sync::atomic::AtomicBool;
    use manekey::frontend::ingress::{
        IngressArbiter,
        external_apdu::{ExternalApdu, FidoGate},
    };
    use manekey::transport::usb::embassy::CcidIoBuffers;
    fn require_handler<
        H: manekey::frontend::apdu::ApduHandler<
                IngressArbiter<FidoGate<'static, ArmSharedGatewayBackend<'static>>>,
            >,
    >() {
    }
    require_handler::<ExternalApdu<manekey::boundary::arm_gateway::ArmApduGateway<'static>, 4096>>(
    );
    static RESERVED: AtomicBool = AtomicBool::new(false);
    let mut arbiter = IngressArbiter::new(FidoGate::new(fido, &RESERVED));
    let mut buffers = CcidIoBuffers::with_apdu(ExternalApdu::<_, 4096>::new(apdu));
    core::hint::black_box((&mut arbiter, &mut buffers));
    core::hint::black_box(
        uart::<FidoGate<'static, ArmSharedGatewayBackend<'static>>, ProductMutex>,
    );
}

#[cfg(all(
    feature = "composite-frontend-link-fixture",
    not(feature = "composite-worker-frontend-candidate")
))]
async fn link_ccid_loop_fixture<'d>(
    ccid: manekey::transport::usb::embassy::CcidUsbClass<
        'd,
        manekey_stm32u575::nonsecure_usb::UsbDriver<'d>,
    >,
    arbiter: &'static manekey::transport::usb::embassy::SharedUsbArbiter<
        manekey::frontend::ingress::external_apdu::FidoGate<
            'static,
            ArmSharedGatewayBackend<'static>,
        >,
    >,
    buffers: &mut manekey::transport::usb::embassy::CcidIoBuffers<
        manekey::frontend::ingress::external_apdu::ExternalApdu<
            manekey::boundary::arm_gateway::ArmApduGateway<'static>,
            4096,
        >,
    >,
) -> ! {
    manekey::transport::usb::embassy::run_ccid_ingress_loop(ccid, arbiter, buffers).await
}

#[cfg(all(
    feature = "composite-frontend-link-fixture",
    not(feature = "composite-worker-frontend-candidate")
))]
#[inline(never)]
fn link_ccid_poll_fixture<'d>(
    ccid: manekey::transport::usb::embassy::CcidUsbClass<
        'd,
        manekey_stm32u575::nonsecure_usb::UsbDriver<'d>,
    >,
    arbiter: &'static manekey::transport::usb::embassy::SharedUsbArbiter<
        manekey::frontend::ingress::external_apdu::FidoGate<
            'static,
            ArmSharedGatewayBackend<'static>,
        >,
    >,
    buffers: &mut manekey::transport::usb::embassy::CcidIoBuffers<
        manekey::frontend::ingress::external_apdu::ExternalApdu<
            manekey::boundary::arm_gateway::ArmApduGateway<'static>,
            4096,
        >,
    >,
    cx: &mut core::task::Context<'_>,
) {
    use core::future::Future;
    let mut future = core::pin::pin!(link_ccid_loop_fixture(ccid, arbiter, buffers));
    let _ = core::hint::black_box(future.as_mut().poll(cx));
}



























































#[cfg(not(feature = "trustzone-usb"))]
#[cortex_m_rt::entry]
/// NS UART frontend; initialize NOLOAD shared state once before gateway use and preserve exclusive ownership.
fn main() -> ! {


    let workspace = unsafe {
        core::ptr::addr_of_mut!(SHARED).write(ArmGatewaySharedBuffers::new());
        &mut *core::ptr::addr_of_mut!(SHARED)
    };


    let backend = unsafe { ArmSharedGatewayBackend::new(trustzone::NSC_START, workspace) };


    trustzone::run_uart(backend, || {


    })
}

#[cfg(feature = "trustzone-usb")]
#[embassy_executor::main]
/// NS USB/UART frontend; requires matching Secure services/attribution and exclusive shared gateway/IRQ state.
/// Initialize NOLOAD shared state once; TX readiness waiting has no timeout.
async fn main(_spawner: embassy_executor::Spawner) {
    #[cfg(all(
        feature = "composite-frontend-link-fixture",
        not(feature = "composite-worker-frontend-candidate")
    ))]
    core::hint::black_box(
        link_frontend_fixture
            as fn(
                ArmSharedGatewayBackend<'static>,
                manekey::boundary::arm_gateway::ArmApduGateway<'static>,
            ),
    );
    #[cfg(all(
        feature = "composite-frontend-link-fixture",
        not(feature = "composite-worker-frontend-candidate")
    ))]
    core::hint::black_box(
        link_ccid_poll_fixture
            as fn(
                manekey::transport::usb::embassy::CcidUsbClass<
                    'static,
                    manekey_stm32u575::nonsecure_usb::UsbDriver<'static>,
                >,
                &'static manekey::transport::usb::embassy::SharedUsbArbiter<
                    manekey::frontend::ingress::external_apdu::FidoGate<
                        'static,
                        ArmSharedGatewayBackend<'static>,
                    >,
                >,
                &mut manekey::transport::usb::embassy::CcidIoBuffers<
                    manekey::frontend::ingress::external_apdu::ExternalApdu<
                        manekey::boundary::arm_gateway::ArmApduGateway<'static>,
                        4096,
                    >,
                >,
                &mut core::task::Context<'_>,
            ),
    );
    use embassy_futures::join::join;
    #[cfg(not(feature = "composite-worker-frontend-candidate"))]
    use embassy_usb::class::hid::{HidReaderWriter, State};
    #[cfg(not(feature = "composite-worker-frontend-candidate"))]
    use manekey::{
        ctaphid::descriptor::{CtaphidUsbDeviceInfo, REPORT_DESCRIPTOR, REPORT_SIZE},
        transport::usb::embassy::{UsbIngressFrontend, run_hid_ingress_loop},
    };
    use manekey::{frontend::ingress::IngressArbiter, transport::usb::embassy::SharedUsbArbiter};
    use static_cell::StaticCell;
    manekey_stm32u575::nonsecure_usb::start_time();
    manekey_stm32u575::nonsecure_usb::start_uart();


    let workspace = unsafe {
        core::ptr::addr_of_mut!(SHARED).write(ArmGatewaySharedBuffers::new());
        &mut *core::ptr::addr_of_mut!(SHARED)
    };


    let backend = unsafe { ArmSharedGatewayBackend::new(trustzone::NSC_START, workspace) };
    #[cfg(feature = "composite-frontend-runtime-candidate")]
    let backend = {
        static APDU_RESERVED: core::sync::atomic::AtomicBool =
            core::sync::atomic::AtomicBool::new(false);
        manekey::frontend::ingress::external_apdu::FidoGate::new(backend, &APDU_RESERVED)
    };
    static ARBITER: StaticCell<SharedUsbArbiter<ProductBackend, ProductMutex>> = StaticCell::new();
    let arbiter: &'static SharedUsbArbiter<_, ProductMutex> =
        ARBITER.init(embassy_sync::blocking_mutex::Mutex::new(
            core::cell::RefCell::new(IngressArbiter::new(backend)),
        ));
    #[cfg(feature = "composite-worker-frontend-candidate")]
    {
        let mut nvic = unsafe { cortex_m::Peripherals::steal().NVIC };
        unsafe { nvic.set_priority(embassy_stm32::pac::Interrupt::TIM7, 0x80) };
        USB_EXECUTOR
            .start(embassy_stm32::pac::Interrupt::TIM7)
            .spawn(composite_usb_task(arbiter).unwrap());
        join(uart(arbiter), composite_worker_loop()).await;
    }
    #[cfg(not(feature = "composite-worker-frontend-candidate"))]
    {
        let mut frontend = UsbIngressFrontend::new(arbiter);
        let mut fifo = [0; 256];
        let driver = manekey_stm32u575::nonsecure_usb::UsbDriver::new(&mut fifo);
        let identity = CtaphidUsbDeviceInfo::new("ManeKey STM32U575 TZ USB FIDO", "stm32u575-tz");
        let mut config = embassy_usb::Config::new(identity.vendor_id, identity.product_id);
        config.manufacturer = Some(identity.manufacturer);
        config.product = Some(identity.product);
        config.serial_number = identity.serial_number;
        config.max_packet_size_0 = 64;
        config.composite_with_iads = false;
        let mut descriptors = [0; 256];
        let mut bos = [0; 256];
        let mut control = [0; 64];
        let mut state = State::new();
        #[cfg(feature = "usb-ccid")]
        let mut ccid_state = manekey::transport::usb::embassy::CcidUsbState::new();
        let mut builder = embassy_usb::Builder::new(
            driver,
            config,
            &mut descriptors,
            &mut bos,
            &mut [],
            &mut control,
        );
        let hid = HidReaderWriter::<_, REPORT_SIZE, REPORT_SIZE>::new(
            &mut builder,
            &mut state,
            embassy_usb::class::hid::Config {
                report_descriptor: REPORT_DESCRIPTOR,
                request_handler: None,
                poll_ms: identity.poll_ms,
                max_packet_size: 64,
                hid_subclass: embassy_usb::class::hid::HidSubclass::No,
                hid_boot_protocol: embassy_usb::class::hid::HidBootProtocol::None,
            },
        );
        #[cfg(feature = "usb-ccid")]
        let ccid = manekey::transport::usb::embassy::CcidUsbClass::new(
            &mut builder,
            &mut ccid_state,
            64,
            manekey::frontend::ccid::CCID_RESPONSE_MAX as u32,
        );
        let mut device = builder.build();


        let usb = async {
            #[cfg(feature = "usb-ccid")]
            {
                use manekey::transport::usb::embassy::{CcidIoBuffers, run_ccid_ingress_loop};
                #[cfg(not(feature = "composite-frontend-runtime-candidate"))]
                static BUFFERS: StaticCell<CcidIoBuffers> = StaticCell::new();
                #[cfg(feature = "composite-frontend-runtime-candidate")]
                static BUFFERS: StaticCell<CcidIoBuffers<ProductApdu>> = StaticCell::new();
                #[cfg(feature = "composite-frontend-runtime-candidate")]
                let buffers = {
                    let workspace = unsafe {
                        core::ptr::addr_of_mut!(SHARED_APDU_CANDIDATE)
                            .write(manekey::boundary::arm_gateway::ArmApduWorkspace::new());
                        &mut *core::ptr::addr_of_mut!(SHARED_APDU_CANDIDATE)
                    };
                    let gateway = unsafe {
                        manekey::boundary::arm_gateway::ArmApduGateway::new(
                            trustzone::NSC_START + 0x20,
                            workspace,
                        )
                    };
                    BUFFERS.init(CcidIoBuffers::with_apdu(
                        manekey::frontend::ingress::external_apdu::ccid_three_app_router::<_, 4096>(
                            gateway,
                        ),
                    ))
                };
                #[cfg(not(feature = "composite-frontend-runtime-candidate"))]
                let buffers = BUFFERS.init(CcidIoBuffers::new());
                join(
                    device.run(),
                    join(
                        run_hid_ingress_loop(hid, &mut frontend),
                        run_ccid_ingress_loop(ccid, arbiter, buffers),
                    ),
                )
                .await;
            }
            #[cfg(not(feature = "usb-ccid"))]
            join(device.run(), run_hid_ingress_loop(hid, &mut frontend)).await;
        };
        join(usb, uart(arbiter)).await;
    }
}

#[cfg(feature = "trustzone-usb")]
#[cfg(feature = "composite-worker-frontend-candidate")]
#[embassy_executor::task]
async fn composite_usb_task(
    arbiter: &'static manekey::transport::usb::embassy::SharedUsbArbiter<
        ProductBackend,
        ProductMutex,
    >,
) {
    use embassy_futures::join::join;
    use embassy_usb::class::hid::{HidReaderWriter, State};
    use manekey::ctaphid::descriptor::{CtaphidUsbDeviceInfo, REPORT_DESCRIPTOR, REPORT_SIZE};
    use manekey::transport::usb::embassy::{
        CcidIoBuffers, CcidUsbClass, CcidUsbState, UsbIngressFrontend, run_ccid_ingress_loop,
        run_hid_ingress_loop,
    };
    use static_cell::StaticCell;
    static BUFFERS: StaticCell<CcidIoBuffers<ProductApdu>> = StaticCell::new();
    let workspace = unsafe {
        core::ptr::addr_of_mut!(SHARED_APDU_CANDIDATE)
            .write(manekey::boundary::arm_gateway::ArmApduWorkspace::new());
        &mut *core::ptr::addr_of_mut!(SHARED_APDU_CANDIDATE)
    };
    let gateway = unsafe {
        manekey::boundary::arm_gateway::ArmApduGateway::new(trustzone::NSC_START + 0x20, workspace)
    };
    let buffers = BUFFERS.init(CcidIoBuffers::with_apdu(
        manekey::frontend::ingress::external_apdu::ccid_three_app_router::<_, 4096>(gateway),
    ));
    let mut frontend = UsbIngressFrontend::new(arbiter);
    let mut fifo = [0; 256];
    let driver = manekey_stm32u575::nonsecure_usb::UsbDriver::new(&mut fifo);
    let identity = CtaphidUsbDeviceInfo::new("ManeKey STM32U575 TZ USB FIDO", "stm32u575-tz");
    let mut config = embassy_usb::Config::new(identity.vendor_id, identity.product_id);
    config.manufacturer = Some(identity.manufacturer);
    config.product = Some(identity.product);
    config.serial_number = identity.serial_number;
    config.max_packet_size_0 = 64;
    config.composite_with_iads = false;
    let mut descriptors = [0; 256];
    let mut bos = [0; 256];
    #[cfg(feature = "composite-management-frontend-candidate")]
    let mut control = [0; 256];
    #[cfg(not(feature = "composite-management-frontend-candidate"))]
    let mut control = [0; 64];
    let mut state = State::new();
    let mut ccid_state = CcidUsbState::new();
    #[cfg(feature = "composite-management-frontend-candidate")]
    let mut management = {
        let workspace = unsafe {
            core::ptr::addr_of_mut!(SHARED_MANAGEMENT_CANDIDATE)
                .write(manekey::boundary::arm_gateway::ArmCompactServiceWorkspace::new());
            &mut *core::ptr::addr_of_mut!(SHARED_MANAGEMENT_CANDIDATE)
        };
        let gateway = unsafe {
            manekey::boundary::arm_gateway::ArmCompactServiceGateway::new(
                trustzone::NSC_START + 0x60,
                workspace,
            )
        };
        manekey_platform_support::maintenance_usb::UsbHandler::new(SetupManagement {
            gateway: embassy_sync::blocking_mutex::Mutex::new(core::cell::RefCell::new(gateway)),
            cancel_pending: core::cell::Cell::new(false),
        })
    };
    let mut builder = embassy_usb::Builder::new(
        driver,
        config,
        &mut descriptors,
        &mut bos,
        &mut [],
        &mut control,
    );
    let hid = HidReaderWriter::<_, REPORT_SIZE, REPORT_SIZE>::new(
        &mut builder,
        &mut state,
        embassy_usb::class::hid::Config {
            report_descriptor: REPORT_DESCRIPTOR,
            request_handler: None,
            poll_ms: identity.poll_ms,
            max_packet_size: 64,
            hid_subclass: embassy_usb::class::hid::HidSubclass::No,
            hid_boot_protocol: embassy_usb::class::hid::HidBootProtocol::None,
        },
    );
    let ccid = CcidUsbClass::new(
        &mut builder,
        &mut ccid_state,
        64,
        manekey::frontend::ccid::CCID_RESPONSE_MAX as u32,
    );
    #[cfg(feature = "composite-management-frontend-candidate")]
    builder.handler(&mut management);
    let mut device = builder.build();
    join(
        device.run(),
        join(
            run_hid_ingress_loop(hid, &mut frontend),
            run_ccid_ingress_loop(ccid, arbiter, buffers),
        ),
    )
    .await;
}

#[cfg(feature = "composite-worker-frontend-candidate")]
async fn composite_worker_loop() -> ! {
    loop {
        let status: u32;
        unsafe {
            core::arch::asm!("blx r4", in("r4") (trustzone::NSC_START + 0x40) | 1,
                lateout("r0") status, out("r1") _, out("r2") _, out("r3") _, out("r12") _, out("lr") _);
        }
        if status != manekey::security::trusted_status::OK {
            loop {
                cortex_m::asm::wfi();
            }
        }
        embassy_time::Timer::after_millis(1).await;
    }
}

#[cfg(feature = "trustzone-usb")]
async fn uart<
    T: manekey::ctaphid::trusted::TrustedBackend + 'static,
    M: embassy_sync::blocking_mutex::raw::RawMutex + 'static,
>(
    arbiter: &'static manekey::transport::usb::embassy::SharedUsbArbiter<T, M>,
) -> ! {
    use manekey::{
        ctaphid::trusted::TRUSTED_RESPONSE_MAX,
        frontend::internal::{InterconnectCtap2Frontend, InterconnectCtap2Outcome},
    };
    let uart = embassy_stm32::pac::USART1;
    let mut frontend = InterconnectCtap2Frontend::<{ TRUSTED_RESPONSE_MAX + 32 }>::new(0);
    let mut output = [0; TRUSTED_RESPONSE_MAX + 32];
    loop {
        let response = arbiter.lock(|inner| {
            let mut inner = inner.borrow_mut();
            let _ = frontend.poll_cancel(&mut *inner);


            for _ in 0..64 {
                let byte = match manekey_stm32u575::nonsecure_usb::read_uart() {
                    Ok(Some(byte)) => byte,
                    Ok(None) => return None,
                    Err(()) => {
                        frontend.disconnect(&mut *inner);
                        return None;
                    }
                };
                if let Ok(Some(InterconnectCtap2Outcome::Response { len })) =
                    frontend.push_byte(&mut *inner, byte, &mut output)
                {
                    return Some(InterconnectCtap2Outcome::Response { len });
                }
            }
            None
        });
        if let Some(InterconnectCtap2Outcome::Response { len }) = response {


            for byte in &output[..len] {
                while !uart.isr().read().txe() {
                    embassy_time::Timer::after_micros(100).await;
                }
                uart.tdr().write(|r| r.set_dr(*byte as u16));


            }


        }
        if response.is_none() {
            embassy_time::Timer::after_millis(1).await;
        }
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {


    loop {
        cortex_m::asm::wfi();
    }
}
