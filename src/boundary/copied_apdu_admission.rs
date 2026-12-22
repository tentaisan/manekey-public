

use super::{
    apdu_gateway::{self, PrivateWorkspaceSized},
    copied_mailbox::{self, CopiedGateEndpoint},
    mailbox::{MailboxState, WorkerMailbox},
};
use crate::{ctaphid::trusted::TrustedBackend, frontend::apdu::ApduHandler};
use trusted_boundary::SharedMemoryRegion;







pub unsafe fn submit_fido<H: ApduHandler<()>>(
    shared: SharedMemoryRegion,
    descriptor: u32,
    endpoint: &impl CopiedGateEndpoint,
    apdu: &H,
) -> u32 {
    unsafe {
        copied_mailbox::submit_from_shared_with_admission(shared, descriptor, endpoint, |op| {
            copied_mailbox::admit_fido_operation(op, apdu.owns_pending(&()))
        })
    }
}







pub unsafe fn dispatch_apdu<B: TrustedBackend, H: ApduHandler<()>, const N: usize>(
    shared: SharedMemoryRegion,
    descriptor: u32,
    endpoint: &impl WorkerMailbox,
    fido: &B,
    apdu: &mut H,
    scratch: &mut PrivateWorkspaceSized<N>,
    request_limit: u32,
    response_capacity: u32,
) -> u32 {
    unsafe {
        apdu_gateway::dispatch_from_shared_bounded_with_admission(
            shared,
            descriptor,
            apdu,
            &mut (),
            scratch,
            request_limit,
            response_capacity,
            |op| {
                let idle = endpoint.state() == Ok(MailboxState::Idle)
                    && !fido.is_busy()
                    && !fido.is_processing();
                copied_mailbox::admit_apdu_operation(op, idle)
            },
        )
    }
}
