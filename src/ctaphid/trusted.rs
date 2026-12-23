




use super::channel::{MAX_MESSAGE_SIZE, MAX_REQUEST_SIZE};
use super::ctap2::{self, AssertionState, CredentialManagementState};
use super::entropy::EntropySource;
use super::key_store::PrivateKeyStore;
use super::pin_uv_auth::PinUvAuthProvider;
use super::storage::{self, StorageBackend};
use super::u2f;
use super::user_verification::UserVerification;
use crate::presence::{
    NoPresenceObserver, PresenceEvent, PresenceObserver, PresenceReason, PresenceStatus,
    PresenceUiHint, UserPresence,
};
use crate::transport;
use trusted_boundary::{operation, status};


pub const TRUSTED_REQUEST_MAX: usize = MAX_REQUEST_SIZE;

pub const TRUSTED_RESPONSE_MAX: usize = MAX_MESSAGE_SIZE;


pub enum TrustedResult<'a> {

    Response(&'a [u8]),

    UserPresencePending,

    Busy,

    InvalidRequest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PendingOperation {
    Cbor,
    U2fRegister,
    U2fAuthenticate,
}





/// Serialized command backend; adapters own hardware isolation and completion/cancellation semantics.
pub trait TrustedBackend {

    fn set_token_transport(&mut self, _transport: crate::ctaphid::pin_uv_auth::TokenTransport) {}

    fn submit_is_processing(&self) -> bool {
        self.is_processing()
    }
    fn is_processing(&self) -> bool {
        false
    }
    fn begin_transaction(&mut self) {}
    fn finish_transaction(&mut self, _commit: bool) -> bool {
        true
    }
    fn submit_cbor<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a>;
    fn submit_u2f<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a>;
    fn poll<'a>(&'a mut self) -> Option<TrustedResult<'a>>;
    fn cancel(&mut self) -> bool;
    fn is_busy(&self) -> bool;
}


impl<T: TrustedBackend + ?Sized> TrustedBackend for &mut T {
    fn set_token_transport(&mut self, transport: crate::ctaphid::pin_uv_auth::TokenTransport) {
        (**self).set_token_transport(transport);
    }
    fn submit_is_processing(&self) -> bool {
        (**self).submit_is_processing()
    }
    fn is_processing(&self) -> bool {
        (**self).is_processing()
    }
    fn begin_transaction(&mut self) {
        (**self).begin_transaction()
    }
    fn finish_transaction(&mut self, commit: bool) -> bool {
        (**self).finish_transaction(commit)
    }
    fn submit_cbor<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        (**self).submit_cbor(request)
    }
    fn submit_u2f<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        (**self).submit_u2f(request)
    }
    fn poll<'a>(&'a mut self) -> Option<TrustedResult<'a>> {
        (**self).poll()
    }
    fn cancel(&mut self) -> bool {
        (**self).cancel()
    }
    fn is_busy(&self) -> bool {
        (**self).is_busy()
    }
}


/// Owns command state, not a hardware boundary; caller supplies protected storage/crypto and trusted UP/UV.
/// Request-copy omission requires an already private, immutable execution buffer.
/// Reset/cancel and buffer fills do not establish all-path secret erasure.
pub struct TrustedDispatcher<
    B: StorageBackend,
    P: UserPresence,
    V: UserVerification,
    A: PinUvAuthProvider,
    K: PrivateKeyStore,
    E: EntropySource,
    O: PresenceObserver = NoPresenceObserver,
> {
    storage: storage::Storage<B>,
    presence: P,
    presence_observer: O,
    pending_presence_reason: PresenceReason,
    pending_operation: PendingOperation,
    verification: V,
    pin_uv_auth: A,
    key_store: K,
    entropy: E,
    assertion_state: AssertionState,
    credential_management_state: CredentialManagementState,
    transports: &'static [&'static [u8]],
    request: [u8; TRUSTED_REQUEST_MAX],
    request_len: usize,
    pending: bool,
    response: [u8; TRUSTED_RESPONSE_MAX],
}

impl<
    B: StorageBackend,
    P: UserPresence,
    V: UserVerification,
    A: PinUvAuthProvider,
    K: PrivateKeyStore,
    E: EntropySource,
> TrustedDispatcher<B, P, V, A, K, E, NoPresenceObserver>
{

    pub const fn new(
        storage: storage::Storage<B>,
        presence: P,
        verification: V,
        pin_uv_auth: A,
        key_store: K,
        entropy: E,
    ) -> Self {
        Self::new_with_transports(
            storage,
            presence,
            verification,
            pin_uv_auth,
            key_store,
            entropy,
            transport::USB_TRANSPORTS,
        )
    }



    /// Initializes destination without dropping an existing value; caller disposes of old resources first.
    pub fn initialize_in_place(
        destination: &mut core::mem::MaybeUninit<Self>,
        storage: storage::Storage<B>,
        presence: P,
        verification: V,
        pin_uv_auth: A,
        key_store: K,
        entropy: E,
    ) -> &mut Self {
        Self::initialize_in_place_with_transports(
            destination,
            storage,
            presence,
            verification,
            pin_uv_auth,
            key_store,
            entropy,
            transport::USB_TRANSPORTS,
        )
    }


    pub fn initialize_in_place_with_transports<'a>(
        destination: &'a mut core::mem::MaybeUninit<Self>,
        storage: storage::Storage<B>,
        presence: P,
        verification: V,
        pin_uv_auth: A,
        key_store: K,
        entropy: E,
        transports: &'static [&'static [u8]],
    ) -> &'a mut Self {
        Self::initialize_in_place_with_storage(
            destination,
            |slot| slot.write(storage),
            presence,
            verification,
            pin_uv_auth,
            key_store,
            entropy,
            transports,
        )
    }


    pub fn initialize_in_place_with_storage<'a>(
        destination: &'a mut core::mem::MaybeUninit<Self>,
        initialize: impl for<'s> FnOnce(
            &'s mut core::mem::MaybeUninit<storage::Storage<B>>,
        ) -> &'s mut storage::Storage<B>,
        presence: P,
        verification: V,
        pin_uv_auth: A,
        key_store: K,
        entropy: E,
        transports: &'static [&'static [u8]],
    ) -> &'a mut Self {
        Self::initialize_in_place_with_storage_and_observer(
            destination,
            initialize,
            presence,
            verification,
            pin_uv_auth,
            key_store,
            entropy,
            transports,
            crate::presence::NoPresenceObserver,
        )
    }
}

impl<
    B: StorageBackend,
    P: UserPresence,
    V: UserVerification,
    A: PinUvAuthProvider,
    K: PrivateKeyStore,
    E: EntropySource,
    O: PresenceObserver,
> TrustedDispatcher<B, P, V, A, K, E, O>
{

    pub fn initialize_in_place_with_storage_and_observer<'a>(
        destination: &'a mut core::mem::MaybeUninit<Self>,
        initialize: impl for<'s> FnOnce(
            &'s mut core::mem::MaybeUninit<storage::Storage<B>>,
        ) -> &'s mut storage::Storage<B>,
        presence: P,
        verification: V,
        pin_uv_auth: A,
        key_store: K,
        entropy: E,
        transports: &'static [&'static [u8]],
        observer: O,
    ) -> &'a mut Self {
        match Self::try_initialize_in_place_with_storage_and_observer(
            destination,
            initialize,
            presence,
            verification,
            pin_uv_auth,
            |_, _| Ok::<K, core::convert::Infallible>(key_store),
            entropy,
            transports,
            observer,
        ) {
            Ok(initialized) => initialized,
            Err(never) => match never {},
        }
    }


    pub fn try_initialize_in_place_with_storage_and_observer<'a, Error>(
        destination: &'a mut core::mem::MaybeUninit<Self>,
        initialize: impl for<'s> FnOnce(
            &'s mut core::mem::MaybeUninit<storage::Storage<B>>,
        ) -> &'s mut storage::Storage<B>,
        presence: P,
        verification: V,
        pin_uv_auth: A,
        make_key_store: impl FnOnce(&mut storage::Storage<B>, &mut E) -> Result<K, Error>,
        entropy: E,
        transports: &'static [&'static [u8]],
        observer: O,
    ) -> Result<&'a mut Self, Error> {
        Self::try_initialize_in_place_with_backends_and_observer(
            destination,
            initialize,
            presence,
            verification,
            |storage, entropy| Ok((pin_uv_auth, make_key_store(storage, entropy)?)),
            entropy,
            transports,
            observer,
        )
    }


    pub fn try_initialize_in_place_with_backends_and_observer<'a, Error>(
        destination: &'a mut core::mem::MaybeUninit<Self>,
        initialize: impl for<'s> FnOnce(
            &'s mut core::mem::MaybeUninit<storage::Storage<B>>,
        ) -> &'s mut storage::Storage<B>,
        presence: P,
        verification: V,
        make_backends: impl FnOnce(&mut storage::Storage<B>, &mut E) -> Result<(A, K), Error>,
        mut entropy: E,
        transports: &'static [&'static [u8]],
        observer: O,
    ) -> Result<&'a mut Self, Error> {
        struct StorageGuard<T>(*mut T);
        impl<T> Drop for StorageGuard<T> {
            fn drop(&mut self) {

                unsafe { core::ptr::drop_in_place(self.0) }
            }
        }
        let pointer = destination.as_mut_ptr();
        let slot = unsafe {
            &mut *core::ptr::addr_of_mut!((*pointer).storage)
                .cast::<core::mem::MaybeUninit<storage::Storage<B>>>()
        };
        let expected = slot.as_mut_ptr();
        let storage = initialize(slot);
        assert!(
            core::ptr::eq(storage, expected),
            "initializer returned another storage"
        );
        let guard = StorageGuard(expected);
        let (pin_uv_auth, key_store) = make_backends(storage, &mut entropy)?;
        core::mem::forget(guard);


        unsafe {
            core::ptr::addr_of_mut!((*pointer).presence).write(presence);
            core::ptr::addr_of_mut!((*pointer).presence_observer).write(observer);
            core::ptr::addr_of_mut!((*pointer).pending_presence_reason)
                .write(PresenceReason::Other);
            core::ptr::addr_of_mut!((*pointer).pending_operation).write(PendingOperation::Cbor);
            core::ptr::addr_of_mut!((*pointer).verification).write(verification);
            core::ptr::addr_of_mut!((*pointer).pin_uv_auth).write(pin_uv_auth);
            core::ptr::addr_of_mut!((*pointer).key_store).write(key_store);
            core::ptr::addr_of_mut!((*pointer).entropy).write(entropy);
            core::ptr::addr_of_mut!((*pointer).assertion_state).write(AssertionState::new());
            core::ptr::addr_of_mut!((*pointer).credential_management_state)
                .write(CredentialManagementState::new());
            core::ptr::addr_of_mut!((*pointer).transports).write(transports);
            core::ptr::addr_of_mut!((*pointer).request).write_bytes(0, 1);
            core::ptr::addr_of_mut!((*pointer).request_len).write(0);
            core::ptr::addr_of_mut!((*pointer).pending).write(false);
            core::ptr::addr_of_mut!((*pointer).response).write_bytes(0, 1);
        }

        let initialized = unsafe { destination.assume_init_mut() };
        let Self {
            storage: _,
            presence: _,
            presence_observer: _,
            pending_presence_reason: _,
            pending_operation: _,
            verification: _,
            pin_uv_auth: _,
            key_store: _,
            entropy: _,
            assertion_state: _,
            credential_management_state: _,
            transports: _,
            request: _,
            request_len: _,
            pending: _,
            response: _,
        } = initialized;
        Ok(initialized)
    }
}

impl<
    B: StorageBackend,
    P: UserPresence,
    V: UserVerification,
    A: PinUvAuthProvider,
    K: PrivateKeyStore,
    E: EntropySource,
> TrustedDispatcher<B, P, V, A, K, E, NoPresenceObserver>
{




    pub const fn new_with_transports(
        storage: storage::Storage<B>,
        presence: P,
        verification: V,
        pin_uv_auth: A,
        key_store: K,
        entropy: E,
        transports: &'static [&'static [u8]],
    ) -> Self {
        Self::new_with_transports_and_presence_observer(
            storage,
            presence,
            verification,
            pin_uv_auth,
            key_store,
            entropy,
            transports,
            crate::presence::NoPresenceObserver,
        )
    }
}

impl<
    B: StorageBackend,
    P: UserPresence,
    V: UserVerification,
    A: PinUvAuthProvider,
    K: PrivateKeyStore,
    E: EntropySource,
    O: PresenceObserver,
> TrustedDispatcher<B, P, V, A, K, E, O>
{




    pub const fn new_with_transports_and_presence_observer(
        storage: storage::Storage<B>,
        presence: P,
        verification: V,
        pin_uv_auth: A,
        key_store: K,
        entropy: E,
        transports: &'static [&'static [u8]],
        presence_observer: O,
    ) -> Self {
        Self {
            storage,
            presence,
            presence_observer,
            pending_presence_reason: PresenceReason::Other,
            pending_operation: PendingOperation::Cbor,
            verification,
            pin_uv_auth,
            key_store,
            entropy,
            assertion_state: AssertionState::new(),
            credential_management_state: CredentialManagementState::new(),
            transports,
            request: [0; TRUSTED_REQUEST_MAX],
            request_len: 0,
            pending: false,
            response: [0; TRUSTED_RESPONSE_MAX],
        }
    }


    /// Copies a bounded command; poll pending operations and do not replay failed mutations blindly.
    pub fn submit_cbor<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        if self.pending {
            return TrustedResult::Busy;
        }
        if request.is_empty() || request.len() > TRUSTED_REQUEST_MAX {
            return TrustedResult::InvalidRequest;
        }

        self.request[..request.len()].copy_from_slice(request);
        self.request_len = request.len();
        self.pin_uv_auth.finish_reset_request();
        if request == [0x07] {
            match self.pin_uv_auth.policy_state() {
                Ok(policy) if policy.long_touch_reset && !self.presence.supports_hold() => {
                    self.clear_request();
                    self.response[0] = ctap2::status::OPERATION_DENIED;
                    return TrustedResult::Response(&self.response[..1]);
                }
                Err(_) => {
                    self.clear_request();
                    self.response[0] = ctap2::status::OTHER;
                    return TrustedResult::Response(&self.response[..1]);
                }
                _ => {}
            }
        }
        if request == [0x07] && !self.pin_uv_auth.authorize_reset_request() {
            self.clear_request();
            self.response[0] = ctap2::NOT_ALLOWED_STATUS;
            return TrustedResult::Response(&self.response[..1]);
        }

        if let Some(reason) = ctap2::user_presence_reason(&self.request[..self.request_len]) {
            if !self.begin_pending(reason, PendingOperation::Cbor) {
                self.clear_request();
                self.response[0] = ctap2::status::OPERATION_DENIED;
                return TrustedResult::Response(&self.response[..1]);
            }
            return TrustedResult::UserPresencePending;
        }

        self.execute_copied_request()
    }





    /// Copies a bounded APDU; registration uses public development attestation.
    pub fn submit_u2f<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        if self.pending {
            return TrustedResult::Busy;
        }
        if request.is_empty() || request.len() > TRUSTED_REQUEST_MAX {
            return TrustedResult::InvalidRequest;
        }

        self.request[..request.len()].copy_from_slice(request);
        self.request_len = request.len();
        if u2f::register_needs_user_presence(&self.request[..self.request_len]) {
            if !self.begin_pending(
                PresenceReason::MakeCredential,
                PendingOperation::U2fRegister,
            ) {
                self.clear_request();
                let len = u2f::operation_denied_response(&mut self.response);
                return TrustedResult::Response(&self.response[..len]);
            }
            return TrustedResult::UserPresencePending;
        }
        if u2f::authenticate_needs_user_presence(
            &self.request[..self.request_len],
            &mut self.storage,
        ) {
            if !self.begin_pending(
                PresenceReason::GetAssertion,
                PendingOperation::U2fAuthenticate,
            ) {
                self.clear_request();
                let len = u2f::operation_denied_response(&mut self.response);
                return TrustedResult::Response(&self.response[..len]);
            }
            return TrustedResult::UserPresencePending;
        }
        self.execute_copied_u2f_request()
    }


    pub fn poll<'a>(&'a mut self) -> Option<TrustedResult<'a>> {
        if !self.pending {
            return None;
        }

        match self.presence.poll() {
            PresenceStatus::Pending => Some(TrustedResult::UserPresencePending),
            PresenceStatus::TimedOut => {
                let timeout_status = if matches!(self.request.first(), Some(0x07 | 0x0b)) {
                    ctap2::USER_ACTION_TIMEOUT_STATUS
                } else {
                    ctap2::OPERATION_DENIED_STATUS
                };
                let reason = self.pending_presence_reason;
                let operation = self.pending_operation;
                self.presence_observer
                    .on_presence_event(PresenceEvent::TimedOut {
                        reason,
                        ui_hint: PresenceUiHint::Attention,
                    });
                self.finish_pending();
                let response_len = match operation {
                    PendingOperation::Cbor => {
                        self.response[0] = timeout_status;
                        1
                    }
                    PendingOperation::U2fAuthenticate => {
                        u2f::operation_denied_response(&mut self.response)
                    }
                    PendingOperation::U2fRegister => {
                        u2f::operation_denied_response(&mut self.response)
                    }
                };
                Some(TrustedResult::Response(&self.response[..response_len]))
            }
            PresenceStatus::Confirmed => {
                let reason = self.pending_presence_reason;
                self.presence_observer
                    .on_presence_event(PresenceEvent::Confirmed {
                        reason,
                        ui_hint: PresenceUiHint::TouchConfirmed,
                    });
                self.pending = false;





                Some(match self.pending_operation {
                    PendingOperation::Cbor => self.execute_copied_request(),
                    PendingOperation::U2fRegister => self.execute_copied_u2f_request(),
                    PendingOperation::U2fAuthenticate => self.execute_copied_u2f_request(),
                })
            }
        }
    }


    pub fn cancel(&mut self) -> bool {
        if !self.pending {
            return false;
        }
        let reason = self.pending_presence_reason;
        self.presence_observer
            .on_presence_event(PresenceEvent::Cancelled {
                reason,
                ui_hint: PresenceUiHint::Attention,
            });
        self.finish_pending();
        true
    }


    pub fn is_busy(&self) -> bool {
        self.pending
    }



    pub fn with_idle_presence<R>(&mut self, run: impl FnOnce(&mut P, &mut O) -> R) -> Option<R> {
        if self.pending {
            None
        } else {
            Some(run(&mut self.presence, &mut self.presence_observer))
        }
    }

    #[cfg(not(feature = "trusted-no-private-request-copy"))]
    fn execute_copied_request<'a>(&'a mut self) -> TrustedResult<'a> {



        let mut request = [0u8; TRUSTED_REQUEST_MAX];
        let request_len = self.request_len;
        request[..request_len].copy_from_slice(&self.request[..request_len]);
        self.clear_request();

        let data = ctap2::handle_with_transports(
            &request[..request_len],
            &mut self.storage,
            &mut self.presence,
            &mut self.verification,
            &mut self.pin_uv_auth,
            &mut self.key_store,
            &mut self.entropy,
            &mut self.assertion_state,
            &mut self.credential_management_state,
            &mut self.response,
            self.transports,
        );
        self.verification.cancel();
        request[..request_len].fill(0);
        TrustedResult::Response(data)
    }

    #[cfg(not(feature = "trusted-no-private-request-copy"))]
    fn execute_copied_u2f_request<'a>(&'a mut self) -> TrustedResult<'a> {
        let mut request = [0u8; TRUSTED_REQUEST_MAX];
        let request_len = self.request_len;
        request[..request_len].copy_from_slice(&self.request[..request_len]);
        self.clear_request();

        let response_len = u2f::handle_with_trusted_state(
            &request[..request_len],
            &mut self.storage,
            &mut self.key_store,
            &mut self.entropy,
            &mut self.response,
        );
        self.verification.cancel();
        request[..request_len].fill(0);
        TrustedResult::Response(&self.response[..response_len])
    }

    #[cfg(feature = "trusted-no-private-request-copy")]
    fn execute_copied_request<'a>(&'a mut self) -> TrustedResult<'a> {





        let request_len = self.request_len;
        let response_len = {
            let data = ctap2::handle_with_transports(
                &self.request[..request_len],
                &mut self.storage,
                &mut self.presence,
                &mut self.verification,
                &mut self.pin_uv_auth,
                &mut self.key_store,
                &mut self.entropy,
                &mut self.assertion_state,
                &mut self.credential_management_state,
                &mut self.response,
                self.transports,
            );
            data.len()
        };
        self.verification.cancel();
        self.clear_request();
        TrustedResult::Response(&self.response[..response_len])
    }

    #[cfg(feature = "trusted-no-private-request-copy")]
    fn execute_copied_u2f_request<'a>(&'a mut self) -> TrustedResult<'a> {
        let request_len = self.request_len;
        let response_len = u2f::handle_with_trusted_state(
            &self.request[..request_len],
            &mut self.storage,
            &mut self.key_store,
            &mut self.entropy,
            &mut self.response,
        );
        self.verification.cancel();
        self.clear_request();
        TrustedResult::Response(&self.response[..response_len])
    }

    fn finish_pending(&mut self) {
        self.pin_uv_auth.finish_reset_request();
        self.pending = false;
        self.pending_presence_reason = PresenceReason::Other;
        self.pending_operation = PendingOperation::Cbor;
        self.presence.cancel();
        self.verification.cancel();
        self.clear_request();
    }

    fn clear_request(&mut self) {
        self.request[..self.request_len].fill(0);
        self.request_len = 0;
    }

    fn begin_pending(&mut self, reason: PresenceReason, operation: PendingOperation) -> bool {
        self.pending = true;
        self.pending_presence_reason = reason;
        self.pending_operation = operation;
        let long_touch = self
            .pin_uv_auth
            .policy_state()
            .map_or(false, |policy| policy.long_touch_reset);
        if !self
            .presence
            .begin_confirmation(crate::presence::confirmation_condition(reason, long_touch))
        {

            self.presence.cancel();
            self.pending = false;
            return false;
        }
        self.presence_observer
            .on_presence_event(PresenceEvent::WaitStarted {
                reason,
                ui_hint: PresenceUiHint::TouchRequired,
            });
        true
    }
}





































impl<
    B: StorageBackend,
    P: UserPresence,
    V: UserVerification,
    A: PinUvAuthProvider,
    K: PrivateKeyStore,
    E: EntropySource,
    O: PresenceObserver,
> TrustedBackend for TrustedDispatcher<B, P, V, A, K, E, O>
{
    fn set_token_transport(&mut self, transport: crate::ctaphid::pin_uv_auth::TokenTransport) {
        self.pin_uv_auth.set_token_transport(transport);
    }

    fn begin_transaction(&mut self) {
        self.key_store.begin_transaction();
    }
    fn finish_transaction(&mut self, commit: bool) -> bool {
        while let Some(created) = self.key_store.take_created_credential() {
            if commit {
                continue;
            }
            let mut found = None;
            for i in 0..storage::MAX_RECORDS {
                match self.storage.load_record_checked(i) {
                    Ok(Some(record)) if record.credential.id == created.id => {
                        if record.credential.algorithm != created.algorithm
                            || record.credential.key_material != created.material
                        {
                            return false;
                        }
                        found = Some(i);
                    }
                    Ok(_) => {}
                    Err(_) => return false,
                }
            }
            if let Some(index) = found {
                if self.storage.delete_record(index).is_err() {
                    return false;
                }
            }
            if self
                .key_store
                .release_key_material(created.algorithm, &created.material)
                .is_err()
            {
                return false;
            }
        }
        true
    }
    fn submit_cbor<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        TrustedDispatcher::submit_cbor(self, request)
    }

    fn submit_u2f<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        TrustedDispatcher::submit_u2f(self, request)
    }

    fn poll<'a>(&'a mut self) -> Option<TrustedResult<'a>> {
        TrustedDispatcher::poll(self)
    }

    fn cancel(&mut self) -> bool {
        TrustedDispatcher::cancel(self)
    }

    fn is_busy(&self) -> bool {
        TrustedDispatcher::is_busy(self)
    }
}

impl<
    B: StorageBackend,
    P: UserPresence,
    V: UserVerification,
    A: PinUvAuthProvider,
    K: PrivateKeyStore,
    E: EntropySource,
    O: PresenceObserver,
> crate::boundary::mailbox::MailboxService for TrustedDispatcher<B, P, V, A, K, E, O>
{
    fn process(
        &mut self,
        request: &[u8],
        response: &mut [u8],
    ) -> Result<usize, crate::boundary::mailbox::MailboxError> {
        match self.submit_cbor(request) {
            TrustedResult::Response(payload) if payload.len() <= response.len() => {
                response[..payload.len()].copy_from_slice(payload);
                Ok(payload.len())
            }

            TrustedResult::Response(_) | TrustedResult::UserPresencePending => {
                Err(crate::boundary::mailbox::MailboxError::InvalidState)
            }
            TrustedResult::Busy | TrustedResult::InvalidRequest => {
                Err(crate::boundary::mailbox::MailboxError::InvalidTransition)
            }
        }
    }
}

impl<T: TrustedBackend> crate::boundary::mailbox::MailboxOperationService for T {
    fn process_operation(
        &mut self,
        operation_code: u32,
        request: &[u8],
        response: &mut [u8],
    ) -> Result<(u32, usize), crate::boundary::mailbox::MailboxError> {
        let result = match operation_code {
            operation::SUBMIT_CBOR => self.submit_cbor(request),
            operation::SUBMIT_U2F => self.submit_u2f(request),
            operation::POLL => self.poll().unwrap_or(TrustedResult::Busy),
            operation::CANCEL => {
                self.cancel();
                return Ok((status::OK, 0));
            }
            _ => return Ok((status::INVALID_OPERATION, 0)),
        };

        Ok(match result {
            TrustedResult::Response(payload) if payload.len() <= response.len() => {
                response[..payload.len()].copy_from_slice(payload);
                (status::OK, payload.len())
            }
            TrustedResult::Response(_) => (status::OUTPUT_TOO_SMALL, 0),
            TrustedResult::UserPresencePending => (status::USER_PRESENCE_PENDING, 0),
            TrustedResult::Busy => (status::BUSY, 0),
            TrustedResult::InvalidRequest => (status::INVALID_REQUEST, 0),
        })
    }
}
