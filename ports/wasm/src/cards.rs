// SPDX-License-Identifier: AGPL-3.0-only

use alloc::boxed::Box;
use manekey::{
    application::{ApplicationId, ObjectBackend, ObjectError, ObjectKind},
    authorization::{AuthorizationClock, AuthorizationGrant, AuthorizationSession},
    boundary::direct_apdu::DirectApdu,
    crypto_service::rsa::NoRsa,
    frontend::{
        apdu::{ApduHandler, ApduOutcome, ApduReply},
        apdu_router::ApduRouter,
    },
    storage_region::FixedPageRegion,
};
use manekey_platform_support::{
    composition::{BoxedOpenPgpHandler, BoxedPivHandler, boxed_openpgp_parts, boxed_piv_parts},
    object_media::{Flash, applications, binding::Binding, profiles},
    openpgp_only::OpenPgpOnly,
    piv_only::PivOnly,
};
use manekey_rustcrypto::PortableP384;
use zeroize::Zeroizing;

use crate::backend::{self, HostClock, HostEntropy};

pub const APDU_CAPACITY: usize = 16 * 1024 + 32;
const PAGE: usize = manekey::ctaphid::storage::FLASH_SECTOR_SIZE;
const BANK: usize = 32 * 1024;
const CAPACITY: usize = 2 * PAGE + 2 * BANK;
const OBJECTS: usize = BANK - 128;

#[derive(Clone, Copy)]
struct Pages(u32);

impl Pages {
    fn range(&self, offset: u32, len: usize) -> Result<core::ops::Range<usize>, ObjectError> {
        let start = offset as usize;
        let end = start
            .checked_add(len)
            .filter(|end| *end <= CAPACITY)
            .ok_or(ObjectError::Denied)?;
        Ok(start..end)
    }

    fn store(&self, page: usize, data: &[u8]) -> Result<(), ObjectError> {
        if backend::write(self.0, page, data) {
            Ok(())
        } else {
            Err(ObjectError::Io)
        }
    }
}

impl Flash for Pages {
    const WRITE_SIZE: usize = 1;
    const ERASE_SIZE: usize = PAGE;

    fn capacity(&self) -> usize {
        CAPACITY
    }

    fn read(&self, offset: u32, out: &mut [u8]) -> Result<(), ObjectError> {
        let range = self.range(offset, out.len())?;
        let mut page = Zeroizing::new([0; PAGE]);
        let mut source = range.start;
        let mut dest = 0;
        while source < range.end {
            let at = source % PAGE;
            let count = (PAGE - at).min(range.end - source);
            if !backend::read(self.0, source / PAGE, &mut page[..]) {
                return Err(ObjectError::Io);
            }
            out[dest..dest + count].copy_from_slice(&page[at..at + count]);
            source += count;
            dest += count;
        }
        Ok(())
    }

    fn erase(&self, start: u32, end: u32) -> Result<(), ObjectError> {
        if !self.erase_range_valid(start, end) {
            return Err(ObjectError::Denied);
        }
        let blank = [0xff; PAGE];
        for page in start as usize / PAGE..end as usize / PAGE {
            self.store(page, &blank)?;
        }
        Ok(())
    }

    fn program(&self, offset: u32, mut data: &[u8]) -> Result<(), ObjectError> {
        let range = self.range(offset, data.len())?;
        let mut buffer = Zeroizing::new([0; PAGE]);
        let mut start = range.start;
        while !data.is_empty() {
            let index = start / PAGE;
            let at = start % PAGE;
            let n = (PAGE - at).min(data.len());
            if !backend::read(self.0, index, &mut buffer[..]) {
                return Err(ObjectError::Io);
            }
            for (current, next) in buffer[at..at + n].iter_mut().zip(&data[..n]) {
                if *current & *next != *next {
                    return Err(ObjectError::Io);
                }
                *current = *next;
            }
            self.store(index, &buffer[..])?;
            start += n;
            data = &data[n..];
        }
        Ok(())
    }

    fn replace(&self, offset: u32, data: &[u8]) -> Result<(), ObjectError> {
        let range = self.range(offset, data.len())?;
        if !range.start.is_multiple_of(PAGE) || !data.len().is_multiple_of(PAGE) {
            return Err(ObjectError::Denied);
        }
        for (page, data) in (range.start / PAGE..).zip(data.chunks_exact(PAGE)) {
            self.store(page, data)?;
        }
        Ok(())
    }
}

impl AuthorizationClock for HostClock {
    fn now_ms(&self) -> u64 {
        Self::checked_now_ms().unwrap_or(u64::MAX)
    }
}

const fn binding(profile: profiles::Profile) -> Binding<BANK, OBJECTS> {
    Binding::new(profile.layout(
        FixedPageRegion::new(0, PAGE, 2),
        FixedPageRegion::new(2 * PAGE, BANK, 2),
    ))
}
const PIV: Pages = Pages(2);
const OPENPGP: Pages = Pages(3);
const PIV_BINDING: Binding<BANK, OBJECTS> = binding(profiles::PIV);
const OPENPGP_BINDING: Binding<BANK, OBJECTS> = binding(profiles::OPENPGP);
static P384: PortableP384 = PortableP384;

type Piv = applications::Piv<Pages, HostEntropy, HostClock, NoRsa, BANK, OBJECTS>;
type OpenPgp = applications::OpenPgpEcc<Pages, HostEntropy, BANK, OBJECTS>;
type PivApdu = DirectApdu<BoxedPivHandler<APDU_CAPACITY, APDU_CAPACITY>, PivOnly<Box<Piv>>>;
type OpenPgpApdu =
    DirectApdu<BoxedOpenPgpHandler<APDU_CAPACITY, APDU_CAPACITY>, OpenPgpOnly<Box<OpenPgp>>>;

fn piv_apdu(mut backend: Box<Piv>) -> Box<PivApdu> {
    backend.set_p384(&P384);
    let parts = boxed_piv_parts(backend);
    Box::new(DirectApdu::new(parts.handler, parts.context))
}

fn pgp_apdu(backend: Box<OpenPgp>) -> Box<OpenPgpApdu> {
    let parts = boxed_openpgp_parts(backend);
    Box::new(DirectApdu::new(parts.handler, parts.context))
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Card {
    Piv,
    OpenPgp,
}

impl Card {
    pub fn application(self) -> ApplicationId {
        match self {
            Self::Piv => ApplicationId::Piv,
            Self::OpenPgp => ApplicationId::OpenPgp,
        }
    }

    pub fn parse_setup(self, bytes: &[u8]) -> Result<(), ObjectError> {
        match self {
            Self::Piv => {
                if bytes.len() != 48
                    || !manekey::piv::valid_initial_pin(bytes[..8].try_into().unwrap())
                    || !manekey::piv::valid_initial_pin(bytes[8..16].try_into().unwrap())
                {
                    return Err(ObjectError::Denied);
                }
                applications::preflight_blank_piv(&PIV, PIV_BINDING)
            }
            Self::OpenPgp => {
                let (&len, pins) = bytes.split_first().ok_or(ObjectError::Denied)?;
                let len = len as usize;
                if !(6..=127).contains(&len)
                    || !pins
                        .len()
                        .checked_sub(len)
                        .is_some_and(|n| (8..=127).contains(&n))
                {
                    return Err(ObjectError::Denied);
                }
                applications::preflight_blank_openpgp(&OPENPGP, OPENPGP_BINDING)
            }
        }
    }
}

struct LazyCard {
    card: Card,
    app: Option<Box<dyn ApduHandler<()>>>,
}

impl LazyCard {
    const fn new(card: Card) -> Self {
        Self { card, app: None }
    }

    fn open(&self) -> Result<Box<dyn ApduHandler<()>>, ObjectError> {
        match self.card {
            Card::Piv => {
                let mut backend =
                    applications::open_piv(PIV, PIV_BINDING, HostEntropy, HostClock, NoRsa, false)?;
                for object in [
                    manekey::piv::PIN_STATE_OBJECT,
                    manekey::piv::ADMIN_KEY_OBJECT,
                ] {
                    if backend.kind(ApplicationId::Piv, object)? != ObjectKind::PrivateState {
                        return Err(ObjectError::Corrupt);
                    }
                }
                Ok(piv_apdu(backend))
            }
            Card::OpenPgp => {
                let mut backend =
                    applications::open_existing_openpgp_ecc(OPENPGP, OPENPGP_BINDING, HostEntropy)?;
                // The AID and PIN state are written separately during setup.
                manekey::openpgp::data::DataBackend::pw_status(&mut *backend)
                    .map_err(|_| ObjectError::Corrupt)?;
                Ok(pgp_apdu(backend))
            }
        }
    }
}

impl ApduHandler<()> for LazyCard {
    fn handle_apdu<'a>(&'a mut self, context: &mut (), command: &[u8]) -> ApduOutcome<'a> {
        if self.app.is_none() {
            match self.open() {
                Ok(app) => self.app = Some(app),
                Err(error) => {
                    return ApduOutcome::Reply(ApduReply {
                        data: &[],
                        status_word: if error == ObjectError::Missing {
                            0x6a82
                        } else {
                            0x6581
                        },
                    });
                }
            }
        }
        self.app.as_mut().unwrap().handle_apdu(context, command)
    }

    fn poll_deferred<'a>(&'a mut self, context: &mut ()) -> Option<ApduReply<'a>> {
        self.app.as_mut()?.poll_deferred(context)
    }

    fn response_consumed(&mut self, context: &mut ()) {
        if let Some(app) = &mut self.app {
            app.response_consumed(context);
        }
    }

    fn poll_cancel(&mut self, context: &mut ()) {
        if let Some(app) = &mut self.app {
            app.poll_cancel(context);
        }
    }

    fn owns_pending(&self, context: &()) -> bool {
        self.app
            .as_ref()
            .is_some_and(|app| app.owns_pending(context))
    }

    fn disconnect(&mut self, context: &mut ()) {
        if let Some(app) = &mut self.app {
            app.disconnect(context);
        }
    }

    fn cancel_exchange(&mut self, context: &mut ()) {
        if let Some(app) = &mut self.app {
            app.cancel_exchange(context);
        }
    }
}

pub struct Cards(Option<ApduRouter<LazyCard, LazyCard>>);

impl Cards {
    pub const fn new() -> Self {
        Self(None)
    }

    pub fn initialize(
        &mut self,
        card: Card,
        bytes: &[u8],
        session: &AuthorizationSession,
        grant: AuthorizationGrant,
        now: u64,
    ) -> Result<(), ObjectError> {
        self.disconnect();
        match card {
            Card::Piv => {
                applications::initialize_blank_piv(
                    PIV,
                    PIV_BINDING,
                    HostEntropy,
                    HostClock,
                    NoRsa,
                    bytes[..8].try_into().unwrap(),
                    bytes[8..16].try_into().unwrap(),
                    bytes[16..].try_into().unwrap(),
                    session,
                    grant,
                    now,
                )?;
            }
            Card::OpenPgp => {
                let len = bytes[0] as usize + 1;
                applications::initialize_blank_openpgp_ecc(
                    OPENPGP,
                    OPENPGP_BINDING,
                    HostEntropy,
                    &bytes[1..len],
                    &bytes[len..],
                    session,
                    grant,
                    now,
                )?;
            }
        }
        Ok(())
    }

    pub fn disconnect(&mut self) {
        if let Some(router) = &mut self.0 {
            router.disconnect(&mut ());
            router.poll_cancel(&mut ());
        }
    }

    pub fn cancel(&mut self) {
        if let Some(router) = &mut self.0 {
            router.cancel_exchange(&mut ());
            router.poll_cancel(&mut ());
        }
    }

    pub fn submit(&mut self, command: &[u8], output: &mut [u8]) -> usize {
        let router = self.0.get_or_insert_with(|| {
            ApduRouter::new(
                LazyCard::new(Card::Piv),
                manekey::piv::AID,
                LazyCard::new(Card::OpenPgp),
                &manekey::openpgp::RID,
            )
            .and_then(|router| router.with_first_aliases(&[manekey::piv::VERSIONLESS_AID]))
            .and_then(ApduRouter::with_second_aid_prefix)
            .expect("fixed card registrations")
        });
        router.poll_cancel(&mut ());
        match router.handle_apdu(&mut (), command) {
            ApduOutcome::Reply(reply) => {
                let length = encode(output, reply);
                router.response_consumed(&mut ());
                length
            }
            ApduOutcome::Deferred => 0,
            ApduOutcome::Ignored => status(output, 0x6a82),
        }
    }

    pub fn poll(&mut self, output: &mut [u8]) -> usize {
        let Some(router) = &mut self.0 else {
            return 0;
        };
        router.poll_cancel(&mut ());
        let Some(reply) = router.poll_deferred(&mut ()) else {
            return 0;
        };
        let length = encode(output, reply);
        router.response_consumed(&mut ());
        length
    }
}

fn status(out: &mut [u8], word: u16) -> usize {
    out[..2].copy_from_slice(&word.to_be_bytes());
    2
}

fn encode(out: &mut [u8], reply: ApduReply<'_>) -> usize {
    let end = reply.data.len();
    if end + 2 > out.len() {
        return status(out, 0x6700);
    }
    out[..end].copy_from_slice(reply.data);
    end + status(&mut out[end..], reply.status_word)
}
