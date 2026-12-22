// SPDX-License-Identifier: AGPL-3.0-only

#[cfg(not(target_os = "linux"))]
compile_error!("manekey-linux-uhid requires Linux");

pub mod backend;
pub mod confirmation;
pub mod fido_runtime;
#[cfg(feature = "persistent-puat-experimental")]
pub mod persistent;
#[cfg(feature = "composite")]
pub mod shared_fido;
pub mod storage_gate;
pub mod uhid_product;
#[cfg(any(feature = "piv", feature = "openpgp"))]
pub mod vpcd;
