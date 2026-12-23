use super::*;
#[cfg(feature = "pin-journal-transient-heap")]
extern crate alloc;
#[cfg(feature = "pin-journal-transient-heap")]
use zeroize::Zeroizing;



const PIN_PAGE_MAGIC: [u8; 4] = *b"PUV1";
const PIN_PAGE_FORMAT_VERSION: u8 = 1;
pub const PIN_PAGE_COMMIT_MARKER: [u8; 4] = *b"CMIT";
const PIN_PAGE_MAGIC_OFFSET: usize = 0;
const PIN_PAGE_VERSION_OFFSET: usize = 4;
const PIN_PAGE_SEQUENCE_OFFSET: usize = 8;
pub(super) const PIN_PAGE_CHECKSUM_OFFSET: usize = 12;
pub const PIN_PAGE_COMMIT_OFFSET: usize = 16;
const PIN_PAGE_HEADER_LEN: usize = 20;
const PIN_STATE_SET_OFFSET: usize = PIN_PAGE_HEADER_LEN;
const PIN_STATE_RETRIES_OFFSET: usize = PIN_PAGE_HEADER_LEN + 1;
const PIN_STATE_HASH_OFFSET: usize = PIN_PAGE_HEADER_LEN + 2;
const PIN_STATE_HASH_END: usize = PIN_STATE_HASH_OFFSET + 16;





/// Stores full pages then commits separately; adapters own durability, exclusion and confidentiality.
pub trait PinUvAuthPageBackend {

    fn read_pin_page(
        &mut self,
        page: usize,
        buf: &mut [u8; PIN_UV_AUTH_PAGE_SIZE],
    ) -> Result<(), PinStorageError>;


    fn write_pin_page(
        &mut self,
        page: usize,
        buf: &[u8; PIN_UV_AUTH_PAGE_SIZE],
    ) -> Result<(), PinStorageError>;


    fn commit_pin_page(&mut self, page: usize) -> Result<(), PinStorageError>;


    fn cancel_pin_page(&mut self) -> Result<(), PinStorageError> {
        Err(PinStorageError::WriteFailed)
    }
}

#[derive(Clone, Copy)]
enum PinPageSource {
    Empty,
    Committed(usize),
}

struct PinPageState {
    source: PinPageSource,
    sequence: u32,
}





/// Plaintext CRC journal without rollback protection; no valid page currently loads PIN-unset state.
pub struct JournaledPinUvAuthStorage<B: PinUvAuthPageBackend> {
    pub(super) backend: B,
    #[cfg(not(feature = "pin-journal-transient-heap"))]
    page: [u8; PIN_UV_AUTH_PAGE_SIZE],
}

impl<B: PinUvAuthPageBackend> JournaledPinUvAuthStorage<B> {

    pub const fn new(backend: B) -> Self {
        Self {
            backend,
            #[cfg(not(feature = "pin-journal-transient-heap"))]
            page: [0xff; PIN_UV_AUTH_PAGE_SIZE],
        }
    }

    fn load_active_page(
        backend: &mut B,
        page: &mut [u8; PIN_UV_AUTH_PAGE_SIZE],
    ) -> Result<(PinPageState, PinUvAuthState), PinStorageError> {
        backend.read_pin_page(0, page)?;
        let zero_empty = page.iter().all(|byte| *byte == 0xff);
        let page_zero = validate_pin_page(page);

        backend.read_pin_page(1, page)?;
        let page_one = validate_pin_page(page);

        match (page_zero, page_one) {
            (Some((sequence_zero, _)), Some((sequence_one, state_one)))
                if pin_sequence_is_newer(sequence_one, sequence_zero) =>
            {
                Ok((
                    PinPageState {
                        source: PinPageSource::Committed(1),
                        sequence: sequence_one,
                    },
                    state_one,
                ))
            }
            (Some((sequence_zero, state_zero)), _) => {
                backend.read_pin_page(0, page)?;
                Ok((
                    PinPageState {
                        source: PinPageSource::Committed(0),
                        sequence: sequence_zero,
                    },
                    state_zero,
                ))
            }
            (_, Some((sequence_one, state_one))) => Ok((
                PinPageState {
                    source: PinPageSource::Committed(1),
                    sequence: sequence_one,
                },
                state_one,
            )),
            (None, None) => {
                if !zero_empty || !page.iter().all(|byte| *byte == 0xff) {
                    return Err(PinStorageError::ReadFailed);
                }
                page.fill(0xff);
                Ok((
                    PinPageState {
                        source: PinPageSource::Empty,
                        sequence: 0,
                    },
                    PinUvAuthState::new_unset(),
                ))
            }
        }
    }

    fn store_with_page(
        backend: &mut B,
        page: &mut [u8; PIN_UV_AUTH_PAGE_SIZE],
        state: &PinUvAuthState,
    ) -> Result<(), PinStorageError> {
        let (page_state, _) = Self::load_active_page(backend, page)?;
        let target_page = match page_state.source {
            PinPageSource::Committed(0) => 1,
            PinPageSource::Committed(1) | PinPageSource::Empty => 0,
            PinPageSource::Committed(_) => return Err(PinStorageError::WriteFailed),
        };
        let sequence = page_state.sequence.wrapping_add(1);
        page.fill(0xff);
        encode_pin_state(page, state);
        write_pin_page_header(page, sequence);
        let result = backend
            .write_pin_page(target_page, page)
            .and_then(|()| backend.commit_pin_page(target_page));
        if result.is_err() {
            let _ = backend.cancel_pin_page();
        }
        result
    }
}

#[cfg(feature = "pin-journal-transient-heap")]
fn transient_page(
    error: PinStorageError,
) -> Result<Zeroizing<alloc::vec::Vec<u8>>, PinStorageError> {
    let mut page = Zeroizing::new(alloc::vec::Vec::new());
    page.try_reserve_exact(PIN_UV_AUTH_PAGE_SIZE)
        .map_err(|_| error)?;
    page.resize(PIN_UV_AUTH_PAGE_SIZE, 0xff);
    Ok(page)
}

impl<B: PinUvAuthPageBackend> PinUvAuthStateStorage for JournaledPinUvAuthStorage<B> {
    fn load_pin_state(&mut self) -> Result<PinUvAuthState, PinStorageError> {
        #[cfg(feature = "pin-journal-transient-heap")]
        let mut page = transient_page(PinStorageError::ReadFailed)?;
        #[cfg(feature = "pin-journal-transient-heap")]
        let page: &mut [u8; PIN_UV_AUTH_PAGE_SIZE] =
            page.as_mut_slice().try_into().expect("fixed page length");
        #[cfg(not(feature = "pin-journal-transient-heap"))]
        let page = &mut self.page;
        Self::load_active_page(&mut self.backend, page).map(|(_, state)| state)
    }

    fn store_pin_state(&mut self, state: &PinUvAuthState) -> Result<(), PinStorageError> {
        #[cfg(feature = "pin-journal-transient-heap")]
        let mut page = transient_page(PinStorageError::WriteFailed)?;
        #[cfg(feature = "pin-journal-transient-heap")]
        let page: &mut [u8; PIN_UV_AUTH_PAGE_SIZE] =
            page.as_mut_slice().try_into().expect("fixed page length");
        #[cfg(not(feature = "pin-journal-transient-heap"))]
        let page = &mut self.page;
        Self::store_with_page(&mut self.backend, page, state)
    }
}

fn encode_pin_state(page: &mut [u8; PIN_UV_AUTH_PAGE_SIZE], state: &PinUvAuthState) {
    page[PIN_STATE_SET_OFFSET] = if state.pin_is_set() { 1 } else { 0 };
    page[PIN_STATE_RETRIES_OFFSET] = state.retries();
    if state.policy() != PinPolicyState::new() {
        page[PIN_STATE_HASH_END..PIN_STATE_HASH_END + 8].copy_from_slice(&state.policy().encode());
    }
    if let Some(pin_hash) = state.pin_hash() {
        page[PIN_STATE_HASH_OFFSET..PIN_STATE_HASH_END].copy_from_slice(&pin_hash);
    }
}

fn decode_pin_state(page: &[u8; PIN_UV_AUTH_PAGE_SIZE]) -> Option<PinUvAuthState> {
    let retries = page[PIN_STATE_RETRIES_OFFSET];
    let pin_hash = match page[PIN_STATE_SET_OFFSET] {
        0 => None,
        1 => Some(
            page[PIN_STATE_HASH_OFFSET..PIN_STATE_HASH_END]
                .try_into()
                .expect("fixed PIN hash range"),
        ),
        _ => return None,
    };
    let policy = PinPolicyState::decode(&page[PIN_STATE_HASH_END..PIN_STATE_HASH_END + 8])?;
    PinUvAuthState::from_stored(pin_hash, retries).map(|mut state| {
        state.set_policy(policy);
        state
    })
}

fn pin_sequence_is_newer(candidate: u32, current: u32) -> bool {
    candidate != current && candidate.wrapping_sub(current) < (1 << 31)
}

fn write_pin_page_header(page: &mut [u8; PIN_UV_AUTH_PAGE_SIZE], sequence: u32) {
    page[..PIN_PAGE_HEADER_LEN].fill(0xff);
    page[PIN_PAGE_MAGIC_OFFSET..PIN_PAGE_MAGIC_OFFSET + PIN_PAGE_MAGIC.len()]
        .copy_from_slice(&PIN_PAGE_MAGIC);
    page[PIN_PAGE_VERSION_OFFSET] = PIN_PAGE_FORMAT_VERSION;
    page[PIN_PAGE_SEQUENCE_OFFSET..PIN_PAGE_SEQUENCE_OFFSET + 4]
        .copy_from_slice(&sequence.to_be_bytes());
    let checksum = pin_page_checksum(sequence, &page[PIN_PAGE_HEADER_LEN..]);
    page[PIN_PAGE_CHECKSUM_OFFSET..PIN_PAGE_CHECKSUM_OFFSET + 4]
        .copy_from_slice(&checksum.to_be_bytes());
}

fn validate_pin_page(page: &[u8; PIN_UV_AUTH_PAGE_SIZE]) -> Option<(u32, PinUvAuthState)> {
    if page[PIN_PAGE_MAGIC_OFFSET..PIN_PAGE_MAGIC_OFFSET + PIN_PAGE_MAGIC.len()] != PIN_PAGE_MAGIC
        || page[PIN_PAGE_VERSION_OFFSET] != PIN_PAGE_FORMAT_VERSION
        || page[PIN_PAGE_COMMIT_OFFSET..PIN_PAGE_COMMIT_OFFSET + PIN_PAGE_COMMIT_MARKER.len()]
            != PIN_PAGE_COMMIT_MARKER
    {
        return None;
    }

    let sequence = u32::from_be_bytes(
        page[PIN_PAGE_SEQUENCE_OFFSET..PIN_PAGE_SEQUENCE_OFFSET + 4]
            .try_into()
            .expect("fixed PIN sequence range"),
    );
    let stored_checksum = u32::from_be_bytes(
        page[PIN_PAGE_CHECKSUM_OFFSET..PIN_PAGE_CHECKSUM_OFFSET + 4]
            .try_into()
            .expect("fixed PIN checksum range"),
    );

    (pin_page_checksum(sequence, &page[PIN_PAGE_HEADER_LEN..]) == stored_checksum)
        .then(|| decode_pin_state(page).map(|state| (sequence, state)))
        .flatten()
}

fn pin_page_checksum(sequence: u32, payload: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    crc = pin_crc32_update(crc, PIN_PAGE_FORMAT_VERSION);
    for byte in sequence.to_be_bytes() {
        crc = pin_crc32_update(crc, byte);
    }
    for &byte in payload {
        crc = pin_crc32_update(crc, byte);
    }
    !crc
}

fn pin_crc32_update(mut crc: u32, byte: u8) -> u32 {
    crc ^= byte as u32;
    for _ in 0..8 {
        crc = if crc & 1 == 0 {
            crc >> 1
        } else {
            (crc >> 1) ^ 0xedb8_8320
        };
    }
    crc
}
