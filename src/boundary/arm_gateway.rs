

use crate::ctaphid::trusted::{TrustedBackend, TrustedResult};
use trusted_boundary::{
    TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX, TrustedCallDescriptor, operation, status,
};
use zeroize::Zeroize;

pub use super::arm_apdu_gateway::ArmApduWorkspace;
pub type ArmApduGateway<'a> =
    super::arm_apdu_gateway::ArmApduGateway<'a, super::arm_apdu_gateway::ArmNscApduGate>;



pub struct ArmGatewayBackend {
    gateway_address: u32,
    request: [u8; TRUSTED_REQUEST_MAX as usize],
    response: [u8; TRUSTED_RESPONSE_MAX as usize],
    response_len: usize,
    pending: bool,
}







#[repr(C)]

pub struct ArmGatewaySharedBuffers {
    descriptor: TrustedCallDescriptor,
    request: [u8; TRUSTED_REQUEST_MAX as usize],
    response: [u8; TRUSTED_RESPONSE_MAX as usize],
}

impl ArmGatewaySharedBuffers {
    pub const fn new() -> Self {
        Self {
            descriptor: TrustedCallDescriptor {
                request_ptr: 0,
                request_len: 0,
                response_ptr: 0,
                response_capacity: 0,
                response_len: 0,
                status: operation::SUBMIT_CBOR,
            },
            request: [0; TRUSTED_REQUEST_MAX as usize],
            response: [0; TRUSTED_RESPONSE_MAX as usize],
        }
    }
}







pub struct ArmSharedGatewayBackend<'a> {
    gateway_address: u32,
    shared: &'a mut ArmGatewaySharedBuffers,
    response_len: usize,
    pending: bool,
}









pub struct ArmSharedServiceGateway<'a> {
    gateway_address: u32,
    shared: &'a mut ArmGatewaySharedBuffers,
}


#[repr(C)]
pub struct ArmCompactServiceWorkspace<const R: usize, const S: usize> {
    descriptor: TrustedCallDescriptor,
    request: [u8; R],
    response: [u8; S],
}
impl<const R: usize, const S: usize> ArmCompactServiceWorkspace<R, S> {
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
            request: [0; R],
            response: [0; S],
        }
    }
}
impl<const R: usize, const S: usize> Default for ArmCompactServiceWorkspace<R, S> {
    fn default() -> Self {
        Self::new()
    }
}



pub struct ArmCompactServiceGateway<'a, const R: usize, const S: usize> {
    gateway_address: u32,
    shared: &'a mut ArmCompactServiceWorkspace<R, S>,
}
impl<'a, const R: usize, const S: usize> ArmCompactServiceGateway<'a, R, S> {




    pub const unsafe fn new(
        gateway_address: u32,
        shared: &'a mut ArmCompactServiceWorkspace<R, S>,
    ) -> Self {
        Self {
            gateway_address: gateway_address | 1,
            shared,
        }
    }


    pub fn call_with_request(
        &mut self,
        operation_code: u32,
        input: &[u8],
        output: &mut [u8],
    ) -> bool {
        if input.len() > R || output.is_empty() || output.len() > S {
            return false;
        }
        self.shared.request.zeroize();
        self.shared.response.zeroize();
        self.shared.request[..input.len()].copy_from_slice(input);
        self.shared.descriptor = TrustedCallDescriptor {
            request_ptr: if input.is_empty() {
                0
            } else {
                self.shared.request.as_ptr() as u32
            },
            request_len: input.len() as u32,
            response_ptr: self.shared.response.as_mut_ptr() as u32,
            response_capacity: output.len() as u32,
            response_len: 0,
            status: operation_code,
        };
        let returned: u32;
        unsafe {
            core::arch::asm!("blx r4", in("r4") self.gateway_address,
                inout("r0") core::ptr::addr_of_mut!(self.shared.descriptor) as u32 => returned,
                out("r1") _, out("r2") _, out("r3") _, out("r12") _, out("lr") _);
        }
        let valid = returned == status::OK
            && self.shared.descriptor.status == status::OK
            && self.shared.descriptor.response_len as usize == output.len();
        if valid {
            output.copy_from_slice(&self.shared.response[..output.len()]);
        }
        self.shared.request.zeroize();
        self.shared.response.zeroize();
        valid
    }
}

impl<'a> ArmSharedServiceGateway<'a> {


    pub const unsafe fn new(gateway_address: u32, shared: &'a mut ArmGatewaySharedBuffers) -> Self {
        Self {
            gateway_address: gateway_address | 1,
            shared,
        }
    }


    pub fn call(&mut self, operation_code: u32, output: &mut [u8]) -> bool {
        self.call_with_request(operation_code, &[], output)
    }








    pub fn call_with_request(
        &mut self,
        operation_code: u32,
        input: &[u8],
        output: &mut [u8],
    ) -> bool {
        if input.len() > self.shared.request.len() {
            return false;
        }
        if output.is_empty() || output.len() > self.shared.response.len() {
            return false;
        }
        self.shared.request[..input.len()].copy_from_slice(input);
        self.shared.descriptor = TrustedCallDescriptor {
            request_ptr: if input.is_empty() {
                0
            } else {
                self.shared.request.as_ptr() as u32
            },
            request_len: input.len() as u32,
            response_ptr: self.shared.response.as_mut_ptr() as u32,
            response_capacity: output.len() as u32,
            response_len: 0,
            status: operation_code,
        };
        let returned_status: u32;
        unsafe {
            core::arch::asm!(
                "blx r4",
                in("r4") self.gateway_address,
                inout("r0") core::ptr::addr_of_mut!(self.shared.descriptor) as u32 => returned_status,
                out("r1") _, out("r2") _, out("r3") _, out("r12") _, out("lr") _,
            );
        }
        let response_len = usize::try_from(self.shared.descriptor.response_len)
            .ok()
            .filter(|len| *len == output.len())
            .unwrap_or(0);
        let accepted = returned_status == status::OK
            && self.shared.descriptor.status == status::OK
            && response_len == output.len();
        if accepted {
            output.copy_from_slice(&self.shared.response[..response_len]);
        }
        self.shared.request.zeroize();
        self.shared.response.zeroize();
        accepted
    }
}



#[cfg(any(any()                    , feature = "trustzone-card-layout"))]
pub struct ArmCardPinGateway<'a>(ArmSharedServiceGateway<'a>);

#[cfg(any(any()                    , feature = "trustzone-card-layout"))]
impl<'a> ArmCardPinGateway<'a> {



    pub const unsafe fn new(address: u32, workspace: &'a mut ArmGatewaySharedBuffers) -> Self {
        Self(unsafe { ArmSharedServiceGateway::new(address, workspace) })
    }

    pub fn report(&mut self, input: &mut [u8], output: &mut [u8; 64]) -> bool {
        output.zeroize();
        let accepted = input.len() == 64
            && self
                .0
                .call_with_request(operation::CARD_PIN_REPORT, input, output);
        input.zeroize();
        if !accepted {
            output.zeroize();
        }
        accepted
    }


    pub fn disconnect(&mut self) -> bool {
        let mut ack = [0];
        self.0.call(operation::CARD_PIN_DISCONNECT, &mut ack) && ack == [1]
    }
}

#[inline]
fn call_nsc(address: u32, descriptor: u32) -> u32 {
    let returned_status;
    unsafe {
        core::arch::asm!(
            "blx r4",
            in("r4") address,
            inout("r0") descriptor => returned_status,
            out("r1") _,
            out("r2") _,
            out("r3") _,
            out("r12") _,
            out("lr") _,
        );
    }
    returned_status
}

impl<'a> ArmSharedGatewayBackend<'a> {


    pub const unsafe fn new(gateway_address: u32, shared: &'a mut ArmGatewaySharedBuffers) -> Self {
        Self {


            gateway_address: gateway_address | 1,
            shared,
            response_len: 0,
            pending: false,
        }
    }

    fn invoke(&mut self, operation_code: u32, request: &[u8]) -> u32 {
        super::synchronous_call::invoke(
            operation_code,
            request,
            &mut self.shared.request,
            &mut self.shared.response,
            &mut self.shared.descriptor,
            &mut self.response_len,
            |pointer| call_nsc(self.gateway_address, pointer),
        )
    }

    fn result(&self, call_status: u32) -> TrustedResult<'_> {
        super::synchronous_call::result(call_status, &self.shared.response, self.response_len)
    }
}

impl TrustedBackend for ArmSharedGatewayBackend<'_> {
    fn submit_cbor<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        let call_status = self.invoke(operation::SUBMIT_CBOR, request);
        self.pending = call_status == status::USER_PRESENCE_PENDING;
        self.result(call_status)
    }

    fn submit_u2f<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        let call_status = self.invoke(operation::SUBMIT_U2F, request);
        self.pending = call_status == status::USER_PRESENCE_PENDING;
        self.result(call_status)
    }

    fn poll(&mut self) -> Option<TrustedResult<'_>> {
        if !self.pending {
            return None;
        }
        let call_status = self.invoke(operation::POLL, &[]);
        self.pending = call_status == status::USER_PRESENCE_PENDING;
        Some(self.result(call_status))
    }

    fn cancel(&mut self) -> bool {
        if !self.pending {
            return false;
        }
        let call_status = self.invoke(operation::CANCEL, &[]);
        self.pending = false;
        call_status == status::OK
    }

    fn is_busy(&self) -> bool {
        self.pending
    }
}

impl ArmGatewayBackend {






    pub const unsafe fn new(gateway_address: u32) -> Self {
        Self {
            gateway_address,
            request: [0; TRUSTED_REQUEST_MAX as usize],
            response: [0; TRUSTED_RESPONSE_MAX as usize],
            response_len: 0,
            pending: false,
        }
    }

    fn invoke(&mut self, operation_code: u32, request: &[u8]) -> u32 {
        let mut descriptor = TrustedCallDescriptor {
            request_ptr: 0,
            request_len: 0,
            response_ptr: 0,
            response_capacity: 0,
            response_len: 0,
            status: 0,
        };
        super::synchronous_call::invoke(
            operation_code,
            request,
            &mut self.request,
            &mut self.response,
            &mut descriptor,
            &mut self.response_len,
            |pointer| call_nsc(self.gateway_address, pointer),
        )
    }

    fn result(&self, call_status: u32) -> TrustedResult<'_> {
        super::synchronous_call::result(call_status, &self.response, self.response_len)
    }
}

impl TrustedBackend for ArmGatewayBackend {
    fn submit_cbor<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        let call_status = self.invoke(operation::SUBMIT_CBOR, request);
        self.pending = call_status == status::USER_PRESENCE_PENDING;
        self.result(call_status)
    }

    fn submit_u2f<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        let call_status = self.invoke(operation::SUBMIT_U2F, request);
        self.pending = call_status == status::USER_PRESENCE_PENDING;
        self.result(call_status)
    }

    fn poll(&mut self) -> Option<TrustedResult<'_>> {
        if !self.pending {
            return None;
        }
        let call_status = self.invoke(operation::POLL, &[]);
        self.pending = call_status == status::USER_PRESENCE_PENDING;
        Some(self.result(call_status))
    }

    fn cancel(&mut self) -> bool {
        if !self.pending {
            return false;
        }
        let call_status = self.invoke(operation::CANCEL, &[]);
        self.pending = false;
        call_status == status::OK
    }

    fn is_busy(&self) -> bool {
        self.pending
    }
}
