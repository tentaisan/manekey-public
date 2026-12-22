

#[cfg(feature = "riscv-ecall-small-buffers")]
use crate::ctaphid::trusted::{TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX};
use crate::ctaphid::trusted::{TrustedBackend, TrustedResult};
#[cfg(not(feature = "riscv-ecall-small-buffers"))]
use trusted_boundary::{TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX};
use trusted_boundary::{TrustedCallDescriptor, operation, status};

core::arch::global_asm!(
    r#"
    .section .text.pmp_user_ecall_wrapper, "ax"
    .global manekey_riscv_pmp_trusted_ecall
    .align 2
manekey_riscv_pmp_trusted_ecall:
    .option push
    .option norvc
    ecall
    ret
    .option pop
"#
);

unsafe extern "C" {
    fn manekey_riscv_pmp_trusted_ecall(ecall_id: u32, descriptor_ptr: u32) -> u32;
}



pub struct RiscvPmpApduGate;


pub type RiscvPmpApduGateway<'a> =
    crate::boundary::shared_apdu_gateway::ArmApduGateway<'a, RiscvPmpApduGate>;
pub use crate::boundary::shared_apdu_gateway::ArmApduWorkspace as RiscvPmpApduWorkspace;

// The two call workspaces alone must fit the existing 16 KiB large-message
// PMP window. The port must additionally account for its USB objects, alignment
// and linker-selected region before enabling both gateways.
const _: () = assert!(
    core::mem::size_of::<RiscvPmpEcallBackend>() + core::mem::size_of::<RiscvPmpApduWorkspace>()
        <= 16 * 1024
);

impl crate::boundary::local_trusted_call::TrustedCallGate for RiscvPmpApduGate {
    fn invoke(&mut self, descriptor_ptr: u32) -> u32 {
        // The gateway's unsafe constructor requires an authorized shared workspace.
        unsafe {
            manekey_riscv_pmp_trusted_ecall(
                crate::boundary::riscv_pmp::APDU_CALL_ECALL_ID,
                descriptor_ptr,
            )
        }
    }
}


#[repr(C)]
pub struct RiscvPmpManagementWorkspace {
    descriptor: TrustedCallDescriptor,
    request: [u8; 259],
    response: [u8; 2],
}
impl RiscvPmpManagementWorkspace {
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
            request: [0; 259],
            response: [0; 2],
        }
    }


    pub fn exchange(&mut self, input: &[u8]) -> Option<[u8; 2]> {
        use zeroize::Zeroize;
        if input.is_empty() || input.len() > self.request.len() {
            return None;
        }
        self.request[..input.len()].copy_from_slice(input);
        self.response.zeroize();
        self.descriptor = TrustedCallDescriptor {
            request_ptr: self.request.as_ptr() as u32,
            request_len: input.len() as u32,
            response_ptr: self.response.as_mut_ptr() as u32,
            response_capacity: 2,
            response_len: 0,
            status: operation::COMPOSITE_MANAGEMENT,
        };
        let result = unsafe {
            manekey_riscv_pmp_trusted_ecall(
                crate::boundary::riscv_pmp::MANAGEMENT_CALL_ECALL_ID,
                core::ptr::addr_of_mut!(self.descriptor) as u32,
            )
        };
        self.request.zeroize();
        let reply = if result == status::OK
            && self.descriptor.status == status::OK
            && self.descriptor.response_len == 2
        {
            Some(self.response)
        } else {
            None
        };
        self.response.zeroize();
        reply
    }
}





#[repr(C)]
// Place the entire backend in memory authorized as shared by the M-mode monitor.
// The port owns trap routing/PMP and validates descriptor operation, ranges and
// buffer ownership. Keep shared inputs stable until the synchronous call returns.
pub struct RiscvPmpEcallBackend {
    ecall_id: u32,
    descriptor: TrustedCallDescriptor,
    request: [u8; TRUSTED_REQUEST_MAX as usize],
    response: [u8; TRUSTED_RESPONSE_MAX as usize],
    response_len: usize,
    pending: bool,
}

const _: () = assert!(
    core::mem::size_of::<RiscvPmpEcallBackend>()
        <= crate::boundary::riscv_pmp::SHARED_CALL_REGION_SOFT_LIMIT
);

impl RiscvPmpEcallBackend {

    pub const fn new(ecall_id: u32) -> Self {
        Self {
            ecall_id,
            descriptor: TrustedCallDescriptor {
                request_ptr: 0,
                request_len: 0,
                response_ptr: 0,
                response_capacity: 0,
                response_len: 0,
                status: 0,
            },
            request: [0; TRUSTED_REQUEST_MAX as usize],
            response: [0; TRUSTED_RESPONSE_MAX as usize],
            response_len: 0,
            pending: false,
        }
    }


    pub const fn manekey() -> Self {
        Self::new(crate::boundary::riscv_pmp::TRUSTED_CALL_ECALL_ID)
    }

    fn invoke(&mut self, operation_code: u32, request: &[u8]) -> u32 {
        super::synchronous_call::invoke(
            operation_code,
            request,
            &mut self.request,
            &mut self.response,
            &mut self.descriptor,
            &mut self.response_len,
            // The trap-return landing path requires the 32-bit ecall/ret wrapper.
            |pointer| unsafe { manekey_riscv_pmp_trusted_ecall(self.ecall_id, pointer) },
        )
    }

    fn result(&self, call_status: u32) -> TrustedResult<'_> {
        super::synchronous_call::result(call_status, &self.response, self.response_len)
    }
}

impl TrustedBackend for RiscvPmpEcallBackend {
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
