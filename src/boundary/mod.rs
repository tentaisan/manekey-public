

pub mod apdu_gateway;
pub mod apdu_mailbox;
pub mod management_gateway;

#[cfg(any(
    test,
    all(
        target_arch = "arm",
        target_os = "none",
        any(feature = "arm-m-frontend", feature = "trustzone-nonsecure-image")
    ),
    all(
        target_arch = "riscv32",
        target_os = "none",
        feature = "riscv-ecall-backend"
    )
))]
#[path = "arm_gateway/apdu.rs"]
pub mod arm_apdu_gateway;



#[cfg(any(
    test,
    all(
        target_arch = "arm",
        target_os = "none",
        any(feature = "arm-m-frontend", feature = "trustzone-nonsecure-image")
    ),
    all(
        target_arch = "riscv32",
        target_os = "none",
        feature = "riscv-ecall-backend"
    )
))]
pub use arm_apdu_gateway as shared_apdu_gateway;

#[cfg(all(target_arch = "arm", target_os = "none", feature = "arm-m-frontend"))]
pub mod arm_m_frontend;
pub mod arm_m_mpu;
#[cfg(all(target_arch = "arm", target_os = "none", feature = "arm-m-thread-once"))]
pub mod arm_m_thread_once;
pub mod armv7_m_mpu;

#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    feature = "trustzone-nonsecure-image"
))]
pub mod arm_gateway;
#[cfg(all(
    target_arch = "arm",
    target_os = "none",
    feature = "trustzone-secure-layout"
))]
pub mod arm_trustzone;
pub mod ble_bond_gateway;
pub mod bounded_transport;


#[cfg(feature = "boundary-lease")]
pub mod cooperative_lease;
pub mod copied_apdu_admission;
pub mod copied_mailbox;
pub mod direct_apdu;
pub mod gateway;
#[cfg(feature = "std")]
pub mod host_apdu_worker;
#[cfg(feature = "std")]
pub mod host_worker;
pub mod local_trusted_call;
pub mod mailbox;
pub mod mailbox_backend;
#[cfg(feature = "object-mailbox")]
pub mod object_mailbox;
pub mod pmp_stack;
#[cfg(all(
    target_arch = "riscv32",
    target_os = "none",
    feature = "riscv-ecall-backend"
))]
pub mod riscv_ecall;
#[cfg(feature = "riscv-pmp-event-mailbox")]
pub mod riscv_event_mailbox;
pub mod riscv_pmp;
pub mod storage_mailbox;
#[cfg(any(
    test,
    all(
        target_arch = "arm",
        target_os = "none",
        feature = "trustzone-nonsecure-image"
    ),
    all(
        target_arch = "riscv32",
        target_os = "none",
        feature = "riscv-ecall-backend"
    )
))]
mod synchronous_call;
#[cfg(any(target_has_atomic = "8", feature = "critical-section-atomics"))]
pub mod trusted_owner;
