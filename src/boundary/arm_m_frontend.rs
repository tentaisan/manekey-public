
use crate::{
    boundary::local_trusted_call::{SharedTrustedCallBackend, SharedTrustedCallState},
    ctaphid::trusted::TRUSTED_RESPONSE_MAX,
    frontend::{
        ccid::{CCID_RESPONSE_MAX, CcidFrontend},
        ctaphid::CtaphidReportFrontend,
        fido_apdu::FidoApduFrontend,
        ingress::{IngressArbiter, IngressId, IngressKind},
        internal::{InterconnectCtap2Frontend, InterconnectCtap2Outcome},
    },
    security::trusted_status,
    transport::{boundary_link::CopyPacket, usb::ccid_bulk::CcidBulkAssembler},
};
type BulkPacket = CopyPacket<64>;
#[repr(C)]
/// Unprivileged frontend workspace. The port configures its memory permissions.
pub struct Workspace<A = FidoApduFrontend, const N: usize = CCID_RESPONSE_MAX> {
    pub call: SharedTrustedCallState,
    response: [u8; TRUSTED_RESPONSE_MAX + 32],
    hid: CtaphidReportFrontend,
    report: [u8; 64],
    ccid: CcidFrontend<A>,
    ccid_request: CcidBulkAssembler<N>,
    ccid_response: [u8; N],
    ccid_packet: BulkPacket,
    #[cfg(feature = "privileged-ble-frontend")]
    ble: BleWorkspace,
}
#[cfg(feature = "privileged-ble-frontend")]
const BLE_RESPONSE_FRAGMENTS: usize = 1 + TRUSTED_RESPONSE_MAX.saturating_sub(61).div_ceil(63);
#[cfg(feature = "privileged-ble-frontend")]
struct BleWorkspace {
    frontend: crate::frontend::ble::BleFidoIngressFrontend,
    packet: crate::transport::ble::boundary_slots::BlePacket,
    sink: crate::transport::ble::BleFidoFragmentQueue<BLE_RESPONSE_FRAGMENTS, 64>,
}
impl Workspace<FidoApduFrontend> {
    pub const fn new() -> Self {
        Self::with_apdu(FidoApduFrontend::new_ccid(0))
    }
}
impl<A, const N: usize> Workspace<A, N> {
    pub const fn with_apdu(apdu: A) -> Self {
        Self {
            call: SharedTrustedCallState::new(),
            response: [0; TRUSTED_RESPONSE_MAX + 32],
            hid: CtaphidReportFrontend::new(),
            report: [0; 64],
            ccid: CcidFrontend::with_apdu(apdu),
            ccid_request: CcidBulkAssembler::new(),
            ccid_response: [0; N],
            ccid_packet: BulkPacket {
                len: 0,
                data: [0; 64],
            },
            #[cfg(feature = "privileged-ble-frontend")]
            ble: BleWorkspace {
                frontend: crate::frontend::ble::BleFidoIngressFrontend::new(
                    64,
                    IngressId::new(IngressKind::Ble, 0),
                ),
                packet: crate::transport::ble::boundary_slots::BlePacket::empty(),
                sink: crate::transport::ble::BleFidoFragmentQueue::new(),
            },
        }
    }



    pub fn init_in_place(destination: &mut core::mem::MaybeUninit<Self>, apdu: A) -> &mut Self {
        let p = destination.as_mut_ptr();

        unsafe {
            core::ptr::addr_of_mut!((*p).call).write(SharedTrustedCallState::new());
            core::ptr::addr_of_mut!((*p).response).write_bytes(0, 1);
            core::ptr::addr_of_mut!((*p).hid).write(CtaphidReportFrontend::new());
            core::ptr::addr_of_mut!((*p).report).write_bytes(0, 1);
            core::ptr::addr_of_mut!((*p).ccid).write(CcidFrontend::with_apdu(apdu));
            core::ptr::addr_of_mut!((*p).ccid_request).write(CcidBulkAssembler::new());
            core::ptr::addr_of_mut!((*p).ccid_response).write_bytes(0, 1);
            core::ptr::addr_of_mut!((*p).ccid_packet).write(BulkPacket {
                len: 0,
                data: [0; 64],
            });
            #[cfg(feature = "privileged-ble-frontend")]
            core::ptr::addr_of_mut!((*p).ble).write(BleWorkspace {
                frontend: crate::frontend::ble::BleFidoIngressFrontend::new(
                    64,
                    IngressId::new(IngressKind::Ble, 0),
                ),
                packet: crate::transport::ble::boundary_slots::BlePacket::empty(),
                sink: crate::transport::ble::BleFidoFragmentQueue::new(),
            });
            &mut *p
        }
    }
}



#[repr(C)]
pub struct CardWorkspace<A, const N: usize> {
    ccid: CcidFrontend<A>,
    request: CcidBulkAssembler<N>,
    response: [u8; N],
    packet: BulkPacket,
}

impl<A, const N: usize> CardWorkspace<A, N> {
    pub fn init_in_place(destination: &mut core::mem::MaybeUninit<Self>, apdu: A) -> &mut Self {
        let p = destination.as_mut_ptr();
        unsafe {
            core::ptr::addr_of_mut!((*p).ccid).write(CcidFrontend::with_apdu(apdu));
            core::ptr::addr_of_mut!((*p).request).write(CcidBulkAssembler::new());
            core::ptr::addr_of_mut!((*p).response).write_bytes(0, 1);
            core::ptr::addr_of_mut!((*p).packet).write(BulkPacket {
                len: 0,
                data: [0; 64],
            });
            &mut *p
        }
    }
}



pub struct CardRunState {
    generation: u32,
    pending: usize,
    offset: usize,
    last_poll: u32,
}

impl CardRunState {


    pub unsafe fn new() -> Self {
        Self {
            generation: syscall::<10>(0, 0),
            pending: 0,
            offset: 0,
            last_poll: syscall::<5>(0, 0),
        }
    }
}





pub unsafe fn step_card<A: crate::frontend::apdu::ApduHandler<()>, const N: usize>(
    workspace: &mut CardWorkspace<A, N>,
    state: &mut CardRunState,
) {
    let CardRunState {
        generation,
        pending,
        offset,
        last_poll,
    } = state;
    let current = syscall::<10>(0, 0);
    if current != *generation {
        workspace.ccid.disconnect(&mut ());
        workspace.request.reset();
        *pending = 0;
        *offset = 0;
        *generation = current;
    }
    let abort = syscall::<13>(0, 0);
    if abort != u32::MAX {
        workspace
            .ccid
            .begin_abort(&mut (), abort as u8, (abort >> 8) as u8);
        *pending = 0;
        *offset = 0;
        workspace.request.reset();
    }
    if *pending == 0 {
        let len = syscall::<11>(
            core::ptr::addr_of_mut!(workspace.packet) as u32,
            *generation,
        );
        if len > 0 && len <= 65 {
            if let Ok(Some(message)) = workspace
                .request
                .push(&workspace.packet.data[..(len - 1) as usize])
            {
                *pending = workspace
                    .ccid
                    .handle_message(&mut (), message, &mut workspace.response)
                    .unwrap_or(0);
                workspace.request.reset();
                *offset = 0;
            }
        } else {
            let now = syscall::<5>(0, 0);
            if now.wrapping_sub(*last_poll) >= 100 {
                *pending = workspace
                    .ccid
                    .poll(&mut (), &mut workspace.response)
                    .ok()
                    .flatten()
                    .unwrap_or(0);
                *last_poll = now;
            }
        }
    }
    if *pending != 0 {
        let end = (*offset + 64).min(*pending);
        let len = end - *offset;
        workspace.packet.len = len as u32;
        workspace.packet.data[..len].copy_from_slice(&workspace.response[*offset..end]);
        if syscall::<12>(core::ptr::addr_of!(workspace.packet) as u32, *generation)
            == trusted_status::OK
        {
            *offset = end;
            if len < 64 {
                *pending = 0;
                *offset = 0;
            }
        }
    }
}






pub unsafe fn run_card<A: crate::frontend::apdu::ApduHandler<()>, const N: usize>(
    workspace: &mut CardWorkspace<A, N>,
) -> ! {
    let mut state = unsafe { CardRunState::new() };
    loop {
        unsafe { step_card(workspace, &mut state) };
    }
}
fn syscall<const N: u8>(arg0: u32, arg1: u32) -> u32 {
    let result;
    unsafe {
        core::arch::asm!("svc {n}", n = const N, inout("r0") arg0 => result, in("r1") arg1);
    }
    result
}



/// # Safety
/// Own the initialized U-readable/writable workspace and run on unprivileged PSP.
/// The port must implement the expected SVC ABI, validate/copy all arguments and exclude concurrent access.
pub unsafe fn run(workspace: &mut Workspace) -> ! {
    unsafe { run_with_apdu(workspace) }
}




pub unsafe fn run_with_apdu<A, const N: usize>(workspace: &mut Workspace<A, N>) -> !
where
    for<'a, 'b> A: crate::frontend::apdu::ApduHandler<
            IngressArbiter<
                crate::frontend::ingress::external_apdu::FidoGate<
                    'b,
                    SharedTrustedCallBackend<'a, crate::boundary::arm_m_mpu::SvcTrustedCallGate>,
                >,
            >,
        >,
{
    let backend = unsafe {
        SharedTrustedCallBackend::with_gate(
            &mut workspace.call,
            crate::boundary::arm_m_mpu::SvcTrustedCallGate,
        )
    };
    let reserved = core::sync::atomic::AtomicBool::new(false);
    let mut arbiter = IngressArbiter::new(crate::frontend::ingress::external_apdu::FidoGate::new(
        backend, &reserved,
    ));
    let mut frontend = InterconnectCtap2Frontend::<{ TRUSTED_RESPONSE_MAX + 32 }>::new(0);
    let ingress = IngressId::new(IngressKind::UsbHid, 0);
    let mut generation = syscall::<10>(0, 0);
    let mut last_poll = syscall::<5>(0, 0);
    let mut ccid_pending = 0;
    let mut ccid_offset = 0;
    let mut ccid_poll = syscall::<5>(0, 0);
    #[cfg(feature = "privileged-ble-frontend")]
    let (mut ble_generation, mut ble_offset, mut ble_poll) = (syscall::<16>(0, 0), 0, last_poll);
    loop {
        let _ = frontend.poll_cancel(&mut arbiter);
        #[cfg(feature = "privileged-ble-frontend")]
        {
            use crate::transport::ble::{BleFidoProfileHandler, boundary_slots::BlePacket};
            let ble = &mut workspace.ble;
            let current = syscall::<16>(0, 0);
            if current != ble_generation {
                ble.frontend.bind(&mut arbiter).on_disconnect();
                ble.sink.clear();
                ble_offset = 0;
                ble_generation = current;
            }
            if ble.sink.fragments().count() == 0 {
                let _ = ble
                    .frontend
                    .bind(&mut arbiter)
                    .settle_disconnected_backend();
                if syscall::<17>(core::ptr::addr_of_mut!(ble.packet) as u32, ble_generation) != 0 {
                    if let Some(bytes) = ble.packet.bytes() {
                        let _ = ble
                            .frontend
                            .bind(&mut arbiter)
                            .handle_control_point_write::<64>(bytes, &mut ble.sink);
                    }
                } else {
                    let now = syscall::<5>(0, 0);
                    if now.wrapping_sub(ble_poll) >= 100 {
                        let _ = ble
                            .frontend
                            .bind(&mut arbiter)
                            .poll_status::<64>(&mut ble.sink);
                        ble_poll = now;
                    }
                }
            }
            if let Some(bytes) = ble.sink.fragments().nth(ble_offset) {
                ble.packet = BlePacket::from_slice(bytes).unwrap();
                if syscall::<18>(core::ptr::addr_of!(ble.packet) as u32, ble_generation)
                    == trusted_status::OK
                {
                    ble_offset += 1;
                }
            }
            if ble_offset != 0 && ble_offset == ble.sink.fragments().count() {
                ble_offset = 0;
                ble.sink.clear();
            }
        }
        {
            let current = syscall::<10>(0, 0);
            if current != generation {
                workspace.hid.on_link_lost(&mut arbiter, ingress);
                {
                    workspace.ccid.disconnect(&mut arbiter);
                    workspace.ccid_request.reset();
                    ccid_pending = 0;
                    ccid_offset = 0;
                }
                generation = current;
            }
            workspace.hid.service_turn(
                &mut arbiter,
                ingress,
                &mut workspace.report,
                &mut last_poll,
                |report| syscall::<8>(report.as_mut_ptr() as u32, generation) == 64,
                || syscall::<5>(0, 0),
                |report| syscall::<9>(report.as_ptr() as u32, generation) == trusted_status::OK,
            );
        }
        {
            let abort = syscall::<13>(0, 0);
            if abort != u32::MAX {
                workspace
                    .ccid
                    .begin_abort(&mut arbiter, abort as u8, (abort >> 8) as u8);
                ccid_pending = 0;
                ccid_offset = 0;
                workspace.ccid_request.reset();
            }
            if ccid_pending == 0 {
                let len = syscall::<11>(
                    core::ptr::addr_of_mut!(workspace.ccid_packet) as u32,
                    generation,
                );
                if len > 0 && len <= 65 {
                    if let Ok(Some(message)) = workspace
                        .ccid_request
                        .push(&workspace.ccid_packet.data[..(len - 1) as usize])
                    {
                        ccid_pending = workspace
                            .ccid
                            .handle_message(&mut arbiter, message, &mut workspace.ccid_response)
                            .unwrap_or(0);
                        workspace.ccid_request.reset();
                        ccid_offset = 0;
                    }
                } else {
                    let now = syscall::<5>(0, 0);
                    if now.wrapping_sub(ccid_poll) >= 100 {
                        ccid_pending = workspace
                            .ccid
                            .poll(&mut arbiter, &mut workspace.ccid_response)
                            .ok()
                            .flatten()
                            .unwrap_or(0);
                        ccid_poll = now;
                    }
                }
            }
            if ccid_pending != 0 {
                let end = (ccid_offset + 64).min(ccid_pending);
                let len = end - ccid_offset;
                workspace.ccid_packet.len = len as u32;
                workspace.ccid_packet.data[..len]
                    .copy_from_slice(&workspace.ccid_response[ccid_offset..end]);
                if syscall::<12>(
                    core::ptr::addr_of!(workspace.ccid_packet) as u32,
                    generation,
                ) == trusted_status::OK
                {
                    ccid_offset = end;
                    if len < 64 {
                        ccid_pending = 0;
                        ccid_offset = 0;
                    }
                }
            }
        }
        let byte = syscall::<1>(0, 0);
        if byte == u32::MAX {
            continue;
        }

        if byte == u32::MAX - 1 {
            frontend.disconnect(&mut arbiter);
            continue;
        }
        #[cfg(feature = "arm-m-maintenance")]
        if !frontend.is_receiving() && matches!(byte as u8, b'B' | b'R') {
            let _ = syscall::<3>(byte, 0);
            continue;
        }
        #[cfg(feature = "arm-m-maintenance")]
        if !frontend.is_receiving() && byte as u8 == b'?' {
            let _ = syscall::<4>(0, 0);
            continue;
        }
        match frontend.push_byte(&mut arbiter, byte as u8, &mut workspace.response) {
            Ok(Some(InterconnectCtap2Outcome::Response { len })) => {
                let _ = syscall::<2>(workspace.response.as_ptr() as u32, len as u32);
            }
            Err(_) => frontend.disconnect(&mut arbiter),
            _ => {}
        }
    }
}



#[allow(dead_code)]
unsafe fn check_routed_apdu_frontend(
    workspace: &mut Workspace<
        crate::frontend::apdu_router::ApduRouter<
            FidoApduFrontend,
            crate::frontend::ingress::external_apdu::ExternalApdu<
                crate::boundary::arm_apdu_gateway::ArmApduGateway<
                    'static,
                    crate::boundary::arm_m_mpu::SvcApduCallGate<14>,
                >,
                4096,
            >,
        >,
        4108,
    >,
) -> ! {
    unsafe { run_with_apdu(workspace) }
}
