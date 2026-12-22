// SPDX-License-Identifier: AGPL-3.0-only

use manekey::{
    boundary::host_worker::HostWorker,
    ctaphid::{
        pin_uv_auth::TokenTransport,
        trusted::{TRUSTED_RESPONSE_MAX, TrustedBackend, TrustedResult},
    },
    frontend::ingress::{IngressArbiter, IngressId, IngressKind},
};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

struct Shared {
    arbiter: IngressArbiter<HostWorker>,
    disconnected: Option<IngressId>,
    last_submit: Option<IngressId>,
}

impl Shared {
    fn drain(&mut self) {
        if let Some(ingress) = self.disconnected {
            let _ = self.arbiter.poll(ingress);
            if !self.arbiter.is_owned_by(ingress) || self.arbiter.finish_cancel(ingress) {
                self.disconnected = None;
            }
        }
    }

    fn disconnect(&mut self, ingress: IngressId) {
        if self.arbiter.is_owned_by(ingress) {
            self.arbiter.cancel(ingress);
            self.disconnected = Some(ingress);
        }
    }
}

pub struct Endpoint {
    shared: Arc<Mutex<Shared>>,
    ingress: IngressId,
    transport: TokenTransport,
    response: Zeroizing<[u8; TRUSTED_RESPONSE_MAX]>,
}

pub fn split(worker: HostWorker) -> (Endpoint, Endpoint, impl Fn() + Send + 'static) {
    let shared = Arc::new(Mutex::new(Shared {
        arbiter: IngressArbiter::new(worker),
        disconnected: None,
        last_submit: None,
    }));
    let hid = IngressId::new(IngressKind::UsbHid, 0);
    let card = IngressId::new(IngressKind::UsbCcid, 0);
    let endpoint = |ingress, transport| Endpoint {
        shared: shared.clone(),
        ingress,
        transport,
        response: Zeroizing::new([0; TRUSTED_RESPONSE_MAX]),
    };
    let endpoints = (
        endpoint(hid, TokenTransport::Usb),
        endpoint(card, TokenTransport::SmartCard),
    );
    (endpoints.0, endpoints.1, move || {
        if let Ok(mut shared) = shared.lock() {
            shared.disconnect(hid);
        }
    })
}

fn copy<'a>(result: TrustedResult<'_>, out: &'a mut [u8]) -> TrustedResult<'a> {
    out.fill(0);
    match result {
        TrustedResult::Response(bytes) if bytes.len() <= out.len() => {
            out[..bytes.len()].copy_from_slice(bytes);
            TrustedResult::Response(&out[..bytes.len()])
        }
        TrustedResult::Response(_) | TrustedResult::InvalidRequest => TrustedResult::InvalidRequest,
        TrustedResult::UserPresencePending => TrustedResult::UserPresencePending,
        TrustedResult::Busy => TrustedResult::Busy,
    }
}

impl TrustedBackend for Endpoint {
    fn submit_is_processing(&self) -> bool {
        true
    }

    fn is_processing(&self) -> bool {
        self.shared
            .lock()
            .is_ok_and(|mut shared| shared.arbiter.bind(self.ingress).is_processing())
    }

    fn submit_cbor<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        let Ok(mut shared) = self.shared.lock() else {
            return TrustedResult::InvalidRequest;
        };
        shared.drain();
        shared.arbiter.set_idle_token_transport(self.transport);
        let result = shared.arbiter.submit_cbor(self.ingress, request);
        if matches!(result, TrustedResult::UserPresencePending) {
            shared.last_submit = Some(self.ingress);
            return TrustedResult::UserPresencePending;
        }
        copy(result, &mut self.response[..])
    }

    fn submit_u2f<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        let Ok(mut shared) = self.shared.lock() else {
            return TrustedResult::InvalidRequest;
        };
        shared.drain();
        let result = shared.arbiter.submit_u2f(self.ingress, request);
        if matches!(result, TrustedResult::UserPresencePending) {
            shared.last_submit = Some(self.ingress);
            return TrustedResult::UserPresencePending;
        }
        copy(result, &mut self.response[..])
    }

    fn poll<'a>(&'a mut self) -> Option<TrustedResult<'a>> {
        let Ok(mut shared) = self.shared.lock() else {
            return Some(TrustedResult::InvalidRequest);
        };
        shared.drain();
        let reply = shared.arbiter.poll(self.ingress)?;
        Some(copy(reply, &mut self.response[..]))
    }

    fn cancel(&mut self) -> bool {
        self.shared
            .lock()
            .is_ok_and(|mut shared| shared.arbiter.cancel(self.ingress))
    }

    fn is_busy(&self) -> bool {
        self.shared.lock().map_or(true, |mut shared| {
            shared.drain();
            shared.last_submit == Some(self.ingress) && shared.arbiter.is_busy()
        })
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        if let Ok(mut shared) = self.shared.lock() {
            shared.disconnect(self.ingress);
        }
    }
}
