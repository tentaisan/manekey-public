
use crate::boundary::local_trusted_call::TrustedCallGate;
use crate::frontend::apdu::{ApduHandler, ApduOutcome, ApduReply};
use trusted_boundary::{
    APDU_REQUEST_MAX, APDU_RESPONSE_MAX, TrustedCallDescriptor, operation, status,
};
use zeroize::Zeroize;

#[repr(C)]
pub struct ArmApduWorkspaceSized<const REQUEST: usize, const RESPONSE: usize> {
    descriptor: TrustedCallDescriptor,
    request: [u8; REQUEST],
    response: [u8; RESPONSE],
}
pub type ArmApduWorkspace =
    ArmApduWorkspaceSized<{ APDU_REQUEST_MAX as usize }, { APDU_RESPONSE_MAX as usize }>;

impl<const REQUEST: usize, const RESPONSE: usize> ArmApduWorkspaceSized<REQUEST, RESPONSE> {
    pub const fn new() -> Self {
        Self {
            descriptor: TrustedCallDescriptor {
                request_ptr: 0,
                request_len: 0,
                response_ptr: 0,
                response_capacity: 0,
                response_len: 0,
                status: 0,
            },
            request: [0; REQUEST],
            response: [0; RESPONSE],
        }
    }
}
impl<const REQUEST: usize, const RESPONSE: usize> Default
    for ArmApduWorkspaceSized<REQUEST, RESPONSE>
{
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(target_arch = "arm", target_os = "none"))]
pub struct ArmNscApduGate(u32);

#[cfg(all(target_arch = "arm", target_os = "none"))]
impl TrustedCallGate for ArmNscApduGate {
    fn invoke(&mut self, descriptor_ptr: u32) -> u32 {
        let returned: u32;
        // The constructor establishes the NSC entry and workspace ownership.
        unsafe {
            core::arch::asm!("blx r4", in("r4") self.0,
                inout("r0") descriptor_ptr => returned,
                out("r1") _, out("r2") _, out("r3") _, out("r12") _, out("lr") _);
        }
        returned
    }
}

pub struct ArmApduGatewaySized<'a, G: TrustedCallGate, const REQUEST: usize, const RESPONSE: usize>
{
    gate: G,
    workspace: &'a mut ArmApduWorkspaceSized<REQUEST, RESPONSE>,
    pending: bool,
    discarded: bool,
    poisoned: bool,
    pending_control: Option<u32>,
}
pub type ArmApduGateway<'a, G> =
    ArmApduGatewaySized<'a, G, { APDU_REQUEST_MAX as usize }, { APDU_RESPONSE_MAX as usize }>;
#[cfg(all(target_arch = "arm", target_os = "none"))]
impl<'a, const REQUEST: usize, const RESPONSE: usize>
    ArmApduGatewaySized<'a, ArmNscApduGate, REQUEST, RESPONSE>
{



    pub const unsafe fn new(
        address: u32,
        workspace: &'a mut ArmApduWorkspaceSized<REQUEST, RESPONSE>,
    ) -> Self {
        unsafe { Self::with_gate(ArmNscApduGate(address | 1), workspace) }
    }
}

impl<'a, G: TrustedCallGate, const REQUEST: usize, const RESPONSE: usize>
    ArmApduGatewaySized<'a, G, REQUEST, RESPONSE>
{



    pub const unsafe fn with_gate(
        gate: G,
        workspace: &'a mut ArmApduWorkspaceSized<REQUEST, RESPONSE>,
    ) -> Self {
        assert!(REQUEST >= 4 && REQUEST <= APDU_REQUEST_MAX as usize);
        assert!(RESPONSE >= 2 && RESPONSE <= APDU_RESPONSE_MAX as usize);
        Self {
            gate,
            workspace,
            pending: false,
            discarded: false,
            poisoned: false,
            pending_control: None,
        }
    }

    fn call(&mut self, code: u32, request: &[u8], capacity: usize) -> Option<(u32, usize)> {
        self.workspace.request.zeroize();
        self.workspace.response.zeroize();
        self.workspace
            .request
            .get_mut(..request.len())?
            .copy_from_slice(request);
        if capacity == 0 || capacity > self.workspace.response.len() {
            return None;
        }
        self.workspace.descriptor = TrustedCallDescriptor {
            request_ptr: if request.is_empty() {
                0
            } else {
                self.workspace.request.as_ptr() as u32
            },
            request_len: request.len() as u32,
            response_ptr: self.workspace.response.as_mut_ptr() as u32,
            response_capacity: capacity as u32,
            response_len: 0,
            status: code,
        };
        let returned = self
            .gate
            .invoke(core::ptr::addr_of_mut!(self.workspace.descriptor) as u32);
        self.workspace.request.zeroize();
        let descriptor = self.workspace.descriptor;
        let length = descriptor.response_len as usize;
        // A busy gate may reject before it has acquired the descriptor.
        if returned == status::BUSY && descriptor.status == code && length == 0 {
            self.workspace.response.zeroize();
            return Some((status::BUSY, 0));
        }
        if returned != descriptor.status || length > capacity {
            self.workspace.response.zeroize();
            return None;
        }
        self.workspace.response[length..].zeroize();
        Some((returned, length))
    }

    fn control(&mut self, code: u32) {
        match self.call(code, &[], 1) {
            Some((status::OK, 1)) if self.workspace.response[0] <= 1 => {
                self.pending = self.workspace.response[0] != 0;
                self.pending_control = None;
            }
            Some((status::BUSY, 0)) => {
                self.pending = true;
                if code != operation::APDU_STATE {
                    self.pending_control = Some(code);
                }
            }
            _ => {
                self.poisoned = true;
                self.pending = true;
            }
        }
        self.workspace.response.zeroize();
    }

    fn response(&mut self, result: Option<(u32, usize)>) -> Option<ApduReply<'_>> {
        match result {
            Some((status::BUSY, 0)) if self.pending => None,
            Some((status::BUSY, 0)) => Some(ApduReply {
                data: &[],
                status_word: 0x6985,
            }),
            Some((status::USER_PRESENCE_PENDING, 0)) => {
                self.pending = true;
                None
            }
            Some((status::OK, length)) if length >= 2 => {
                self.pending = false;
                Some(ApduReply {
                    data: &self.workspace.response[..length - 2],
                    status_word: u16::from_be_bytes(
                        self.workspace.response[length - 2..length]
                            .try_into()
                            .unwrap(),
                    ),
                })
            }
            _ => {
                self.poisoned = true;
                self.workspace.response.zeroize();
                Some(ApduReply {
                    data: &[],
                    status_word: 0x6581,
                })
            }
        }
    }
}
impl<G: TrustedCallGate, const REQUEST: usize, const RESPONSE: usize> ApduHandler<()>
    for ArmApduGatewaySized<'_, G, REQUEST, RESPONSE>
{
    fn handle_apdu<'a>(&'a mut self, _: &mut (), command: &[u8]) -> ApduOutcome<'a> {
        if self.poisoned || self.pending || !(4..=REQUEST).contains(&command.len()) {
            return ApduOutcome::Reply(ApduReply {
                data: &[],
                status_word: if self.poisoned { 0x6581 } else { 0x6985 },
            });
        }
        self.discarded = false;
        let result = self.call(operation::APDU_SUBMIT, command, RESPONSE);
        match self.response(result) {
            Some(reply) => ApduOutcome::Reply(reply),
            None => ApduOutcome::Deferred,
        }
    }
    fn poll_deferred<'a>(&'a mut self, _: &mut ()) -> Option<ApduReply<'a>> {
        if !self.pending || self.discarded || self.poisoned {
            return None;
        }
        let result = self.call(operation::APDU_POLL, &[], RESPONSE);
        self.response(result)
    }
    fn poll_cancel(&mut self, _: &mut ()) {
        if self.discarded && self.pending && !self.poisoned {
            self.control(self.pending_control.unwrap_or(operation::APDU_STATE));
        }
    }
    fn owns_pending(&self, _: &()) -> bool {
        self.pending || self.poisoned
    }
    fn cancel_exchange(&mut self, _: &mut ()) {
        self.discarded = true;
        if self.pending_control != Some(operation::APDU_DISCONNECT) {
            self.control(operation::APDU_CANCEL);
        }
    }
    fn disconnect(&mut self, _: &mut ()) {
        self.discarded = true;
        self.control(operation::APDU_DISCONNECT);
    }
}
impl<G: TrustedCallGate, const REQUEST: usize, const RESPONSE: usize> Drop
    for ArmApduGatewaySized<'_, G, REQUEST, RESPONSE>
{
    fn drop(&mut self) {
        self.control(operation::APDU_DISCONNECT);
        self.workspace.request.zeroize();
        self.workspace.response.zeroize();
    }
}
