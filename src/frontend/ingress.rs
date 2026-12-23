





use core::{
    cell::Cell,
    sync::atomic::{AtomicBool, Ordering},
};

use crate::ctaphid::trusted::{TrustedBackend, TrustedResult};

pub mod external_apdu;




pub fn reserve_external_if_idle(reserved: &AtomicBool, blocked: bool) -> bool {
    if blocked || reserved.load(Ordering::Acquire) {
        return false;
    }
    reserved.store(true, Ordering::Release);
    true
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum IngressKind {
    UsbHid = 1,
    Ble = 2,
    Nfc = 3,
    Internal = 4,
    UsbCcid = 5,
}





#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Logical routing identity, not peer authentication or a security principal.
pub struct IngressId {
    kind: IngressKind,
    instance: u8,
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IngressRequest {
    owner: IngressId,
    generation: u64,
}

impl IngressRequest {
    pub const fn owner(self) -> IngressId {
        self.owner
    }
}

impl IngressId {
    pub const fn new(kind: IngressKind, instance: u8) -> Self {
        Self { kind, instance }
    }

    pub const fn kind(self) -> IngressKind {
        self.kind
    }

    pub const fn instance(self) -> u8 {
        self.instance
    }
}






/// Serialized ownership of one trusted operation across frontends; callers provide exclusion.
pub struct IngressArbiter<T: TrustedBackend> {
    trusted: T,
    owner: Cell<Option<IngressId>>,
    request: Cell<Option<IngressRequest>>,
    generation: u64,
}

impl<T: TrustedBackend> IngressArbiter<T> {
    pub const fn new(trusted: T) -> Self {
        Self {
            trusted,
            owner: Cell::new(None),
            request: Cell::new(None),
            generation: 0,
        }
    }


    pub fn init_in_place(
        destination: &mut core::mem::MaybeUninit<Self>,
        initialize: impl for<'a> FnOnce(&'a mut core::mem::MaybeUninit<T>) -> &'a mut T,
    ) -> &mut Self {
        let pointer = destination.as_mut_ptr();
        let trusted = unsafe {
            &mut *core::ptr::addr_of_mut!((*pointer).trusted).cast::<core::mem::MaybeUninit<T>>()
        };
        let expected = trusted.as_mut_ptr();
        assert!(core::ptr::eq(initialize(trusted), expected));
        unsafe {
            core::ptr::addr_of_mut!((*pointer).owner).write(Cell::new(None));
            core::ptr::addr_of_mut!((*pointer).request).write(Cell::new(None));
            core::ptr::addr_of_mut!((*pointer).generation).write(0);
            destination.assume_init_mut()
        }
    }

    pub const fn owner(&self) -> Option<IngressId> {
        self.owner.get()
    }


    pub fn request(&self) -> Option<IngressRequest> {
        self.request.get()
    }

    pub fn is_busy(&self) -> bool {
        let trusted_busy = self.trusted.is_busy();
        if !trusted_busy {
            self.owner.set(None);
            self.request.set(None);
        }
        self.owner.get().is_some() || trusted_busy
    }

    pub fn is_owned_by(&self, ingress: IngressId) -> bool {
        self.owner.get() == Some(ingress)
    }




    pub fn reserve_external(&self, reserved: &AtomicBool, blocked: bool) -> bool {
        if blocked || self.is_busy() {
            return false;
        }
        reserve_external_if_idle(reserved, false)
    }

    pub fn submit_cbor<'a>(&'a mut self, ingress: IngressId, request: &[u8]) -> TrustedResult<'a> {
        if self.owner.get().is_some() || self.trusted.is_busy() {
            return TrustedResult::Busy;
        }
        let Some(generation) = self.generation.checked_add(1) else {
            return TrustedResult::Busy;
        };
        match self.trusted.submit_cbor(request) {
            TrustedResult::UserPresencePending => {
                self.generation = generation;
                self.owner.set(Some(ingress));
                self.request.set(Some(IngressRequest {
                    owner: ingress,
                    generation,
                }));
                TrustedResult::UserPresencePending
            }
            result => result,
        }
    }

    pub fn submit_u2f<'a>(&'a mut self, ingress: IngressId, request: &[u8]) -> TrustedResult<'a> {
        if self.owner.get().is_some() || self.trusted.is_busy() {
            return TrustedResult::Busy;
        }
        let Some(generation) = self.generation.checked_add(1) else {
            return TrustedResult::Busy;
        };
        match self.trusted.submit_u2f(request) {
            TrustedResult::UserPresencePending => {
                self.generation = generation;
                self.owner.set(Some(ingress));
                self.request.set(Some(IngressRequest {
                    owner: ingress,
                    generation,
                }));
                TrustedResult::UserPresencePending
            }
            result => result,
        }
    }


    pub fn poll<'a>(&'a mut self, ingress: IngressId) -> Option<TrustedResult<'a>> {
        if self.owner.get() != Some(ingress) {
            return None;
        }
        match self.trusted.poll() {
            None => None,
            Some(TrustedResult::Response(data)) => {
                self.owner.set(None);
                self.request.set(None);
                Some(TrustedResult::Response(data))
            }
            Some(TrustedResult::InvalidRequest) => {
                self.owner.set(None);
                self.request.set(None);
                Some(TrustedResult::InvalidRequest)
            }
            Some(result) => Some(result),
        }
    }


    /// Requests cancellation; acceptance does not imply asynchronous completion.
    pub fn cancel(&mut self, ingress: IngressId) -> bool {
        if self.owner.get() != Some(ingress) {
            return false;
        }
        let accepted = self.trusted.cancel();
        if accepted {
            self.request.set(None);
        }
        if accepted && !self.trusted.is_busy() {
            self.owner.set(None);
        }
        accepted
    }


    pub fn finish_cancel(&mut self, ingress: IngressId) -> bool {
        if self.owner.get() != Some(ingress) || self.trusted.is_busy() {
            return false;
        }
        self.owner.set(None);
        self.request.set(None);
        true
    }

    pub fn into_inner(self) -> T {
        self.trusted
    }


    pub fn set_idle_token_transport(
        &mut self,
        transport: crate::ctaphid::pin_uv_auth::TokenTransport,
    ) {
        if !self.is_busy() {
            self.trusted.set_token_transport(transport);
        }
    }


    pub fn bind(&mut self, ingress: IngressId) -> IngressBackend<'_, T> {
        IngressBackend {
            arbiter: self,
            ingress,
        }
    }
}






pub struct IngressBackend<'a, T: TrustedBackend> {
    arbiter: &'a mut IngressArbiter<T>,
    ingress: IngressId,
}

impl<T: TrustedBackend> TrustedBackend for IngressBackend<'_, T> {
    fn submit_is_processing(&self) -> bool {
        self.arbiter.trusted.submit_is_processing()
    }
    fn is_processing(&self) -> bool {
        self.arbiter.is_owned_by(self.ingress) && self.arbiter.trusted.is_processing()
    }
    fn submit_cbor<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        self.arbiter.submit_cbor(self.ingress, request)
    }

    fn submit_u2f<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        self.arbiter.submit_u2f(self.ingress, request)
    }

    fn poll<'a>(&'a mut self) -> Option<TrustedResult<'a>> {
        self.arbiter.poll(self.ingress)
    }

    fn cancel(&mut self) -> bool {
        self.arbiter.cancel(self.ingress)
    }

    fn is_busy(&self) -> bool {
        self.arbiter.is_busy()
    }
}
