
use crate::usb_policy::{halt_response, with_control_endpoint};
use ch32_hal::{self as hal, peripherals};
use embassy_usb::driver::{
    self, Direction, EndpointAddress, EndpointAllocError, EndpointType, Event, Unsupported,
};
use hal::pac::usbhs::{
    regs::{Ctrl, IntEn},
    vals::{EpRxResponse, EpTog, EpTxResponse},
};

#[cfg(all(not(feature = "usb-fido-mldsa-native"), not(feature = "usb-3ap-es256")))]
type Inner<'d> = hal::usbhs::Driver<'d, peripherals::USBHS, 4, 512>;
#[cfg(all(feature = "usb-3ap-es256", not(feature = "usb-fido-mldsa-native")))]
type Inner<'d> = hal::usbhs::Driver<'d, peripherals::USBHS, 5, 512>;
#[cfg(feature = "usb-fido-mldsa-native")]
type Inner<'d> = hal::usbhs::Driver<'d, peripherals::USBHS, 4, 64>;






























#[cfg(any(
    any()                             ,
    any()                        ,
    feature = "usb-3ap-pmp"
))]
pub struct ControlPipe<'d>(<Inner<'d> as driver::Driver<'d>>::ControlPipe);

#[cfg(feature = "usb-3ap-pmp")]
async fn complete_control<T>(operation: impl core::future::Future<Output = T>) -> Option<T> {
    use core::{future::poll_fn, task::Poll};
    use embassy_futures::select::{Either, select};



    let replaced = poll_fn(|_| {
        let flags = hal::pac::USBHS.int_fg().read();
        if flags.setup_act() || flags.bus_rst() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    });
    match select(replaced, operation).await {
        Either::First(()) => None,
        Either::Second(value) => Some(value),
    }
}

#[cfg(all(
    feature = "usb-3ap-pmp",
    not(any(any()                             , any()                        ))
))]
impl driver::ControlPipe for ControlPipe<'_> {
    fn max_packet_size(&self) -> usize {
        self.0.max_packet_size()
    }
    async fn setup(&mut self) -> [u8; 8] {
        self.0.setup().await
    }
    async fn data_out(
        &mut self,
        data: &mut [u8],
        first: bool,
        last: bool,
    ) -> Result<usize, driver::EndpointError> {
        complete_control(self.0.data_out(data, first, last))
            .await
            .unwrap_or(Err(driver::EndpointError::Disabled))
    }
    async fn data_in(
        &mut self,
        data: &[u8],
        first: bool,
        last: bool,
    ) -> Result<(), driver::EndpointError> {
        complete_control(self.0.data_in(data, first, last))
            .await
            .unwrap_or(Err(driver::EndpointError::Disabled))
    }
    async fn accept(&mut self) {
        let _ = complete_control(self.0.accept()).await;
    }
    async fn reject(&mut self) {
        self.0.reject().await;
    }
    async fn accept_set_address(&mut self, address: u8) {
        let _ = complete_control(self.0.accept_set_address(address)).await;
    }
}





























































pub struct Driver<'d>(Inner<'d>);
impl<'d> Driver<'d> {
    pub fn wrap(inner: Inner<'d>) -> Self {
        Self(inner)
    }
}
pub struct Bus<'d> {
    inner: <Inner<'d> as driver::Driver<'d>>::Bus,
    halted: [Option<u8>; 32],
    control: Ctrl,
    interrupts: IntEn,
}

fn regs() -> hal::pac::usbhs::Usbd {

    unsafe { hal::pac::usbhs::Usbd::from_ptr(hal::pac::USBHS.as_ptr()) }
}

fn enable_control_endpoint() {

    critical_section::with(|_| {
        regs()
            .ep_config()
            .modify(|w| w.0 = with_control_endpoint(w.0));
    });
}

impl<'d> driver::Driver<'d> for Driver<'d> {
    type EndpointOut = <Inner<'d> as driver::Driver<'d>>::EndpointOut;
    type EndpointIn = <Inner<'d> as driver::Driver<'d>>::EndpointIn;
    #[cfg(not(any(
        any()                             ,
        any()                        ,
        feature = "usb-3ap-pmp"
    )))]
    type ControlPipe = <Inner<'d> as driver::Driver<'d>>::ControlPipe;
    #[cfg(any(
        any()                             ,
        any()                        ,
        feature = "usb-3ap-pmp"
    ))]
    type ControlPipe = ControlPipe<'d>;
    type Bus = Bus<'d>;
    fn alloc_endpoint_out(
        &mut self,
        kind: EndpointType,
        address: Option<EndpointAddress>,
        size: u16,
        interval: u8,
    ) -> Result<Self::EndpointOut, EndpointAllocError> {
        self.0.alloc_endpoint_out(kind, address, size, interval)
    }
    fn alloc_endpoint_in(
        &mut self,
        kind: EndpointType,
        address: Option<EndpointAddress>,
        size: u16,
        interval: u8,
    ) -> Result<Self::EndpointIn, EndpointAllocError> {
        self.0.alloc_endpoint_in(kind, address, size, interval)
    }
    fn start(self, size: u16) -> (Self::Bus, Self::ControlPipe) {
        let (inner, pipe) = self.0.start(size);
        enable_control_endpoint();
        #[cfg(any(
            any()                             ,
            any()                        ,
            feature = "usb-3ap-pmp"
        ))]
        let pipe = ControlPipe(pipe);
        let r = hal::pac::USBHS;
        (
            Bus {
                inner,
                halted: [None; 32],
                control: r.ctrl().read(),
                interrupts: r.int_en().read(),
            },
            pipe,
        )
    }
}

impl driver::Bus for Bus<'_> {
    async fn enable(&mut self) {
        critical_section::with(|_| {
            hal::pac::USBHS.ctrl().write_value(self.control);
            hal::pac::USBHS.int_en().write_value(self.interrupts);
        });
        self.inner.enable().await;
        enable_control_endpoint();
    }
    async fn disable(&mut self) {
        let r = hal::pac::USBHS;
        critical_section::with(|_| {
            r.ctrl().modify(|w| w.set_dev_pu_en(false));
            r.int_en().write_value(IntEn(0));
            r.ctrl().modify(|w| {
                w.set_dma_en(false);
                w.set_reset_sie(true);
            });
        });
        embassy_time::Timer::after_micros(10).await;
        critical_section::with(|_| {
            regs().ep_config().write(|_| {});
            r.ctrl().modify(|w| w.set_reset_sie(false));
        });
        self.halted.fill(None);
    }
    async fn poll(&mut self) -> Event {
        let event = self.inner.poll().await;
        if matches!(event, Event::Reset) {

            enable_control_endpoint();
            self.halted.fill(None);


        }
        event
    }
    fn endpoint_set_enabled(&mut self, address: EndpointAddress, enabled: bool) {
        self.halted[address.index()
            + if address.direction() == Direction::In {
                16
            } else {
                0
            }] = None;
        self.inner.endpoint_set_enabled(address, enabled);
    }
    fn endpoint_set_stalled(&mut self, address: EndpointAddress, stalled: bool) {
        let index = address.index();
        let slot = index
            + if address.direction() == Direction::In {
                16
            } else {
                0
            };
        critical_section::with(|_| match address.direction() {
            Direction::Out => regs().ep_rx_ctrl(index).modify(|w| {
                let response = halt_response(
                    w.mask_uep_r_res().to_bits(),
                    &mut self.halted[slot],
                    stalled,
                );
                w.set_mask_uep_r_res(EpRxResponse::from_bits(response));
                if !stalled {
                    w.set_mask_uep_r_tog(EpTog::DATA0);
                }
            }),
            Direction::In => regs().ep_tx_ctrl(index).modify(|w| {
                let response = halt_response(
                    w.mask_uep_t_res().to_bits(),
                    &mut self.halted[slot],
                    stalled,
                );
                w.set_mask_uep_t_res(EpTxResponse::from_bits(response));
                if !stalled {
                    w.set_mask_uep_t_tog(EpTog::DATA0);
                }
            }),
        });
    }
    fn endpoint_is_stalled(&mut self, address: EndpointAddress) -> bool {
        match address.direction() {
            Direction::Out => {
                regs().ep_rx_ctrl(address.index()).read().mask_uep_r_res() == EpRxResponse::STALL
            }
            Direction::In => {
                regs().ep_tx_ctrl(address.index()).read().mask_uep_t_res() == EpTxResponse::STALL
            }
        }
    }
    async fn remote_wakeup(&mut self) -> Result<(), Unsupported> {
        Err(Unsupported)
    }
}
