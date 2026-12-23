

#[cfg(feature = "host-signature-buffers")]
pub(crate) const ATTESTED_AUTH_DATA_LEN: usize = 3072;
#[cfg(all(
    feature = "experimental-large-message-buffers",
    not(feature = "host-signature-buffers")
))]
pub(crate) const ATTESTED_AUTH_DATA_LEN: usize = 1_536;
#[cfg(not(any(
    feature = "experimental-large-message-buffers",
    feature = "host-signature-buffers",
    feature = "hmac-secret-mc"
)))]
pub(crate) const ATTESTED_AUTH_DATA_LEN: usize = 256;
#[cfg(all(
    feature = "hmac-secret-mc",
    not(any(
        feature = "host-signature-buffers",
        feature = "experimental-large-message-buffers"
    ))
))]
pub(crate) const ATTESTED_AUTH_DATA_LEN: usize = 384;

#[cfg(feature = "host-signature-buffers")]
pub(crate) const CREDENTIAL_SIGNATURE_LEN: usize = 4627;
#[cfg(all(
    feature = "experimental-large-message-buffers",
    not(feature = "host-signature-buffers")
))]
pub(crate) const CREDENTIAL_SIGNATURE_LEN: usize = 2_432;
#[cfg(not(any(
    feature = "experimental-large-message-buffers",
    feature = "host-signature-buffers"
)))]
pub(crate) const CREDENTIAL_SIGNATURE_LEN: usize = 256;

#[cfg(feature = "host-signature-buffers")]
pub(crate) const CREDENTIAL_COSE_KEY_LEN: usize = 2624;
#[cfg(all(
    feature = "experimental-large-message-buffers",
    not(feature = "host-signature-buffers")
))]
pub(crate) const CREDENTIAL_COSE_KEY_LEN: usize = 1_344;
#[cfg(not(any(
    feature = "experimental-large-message-buffers",
    feature = "host-signature-buffers"
)))]
pub(crate) const CREDENTIAL_COSE_KEY_LEN: usize = 128;
