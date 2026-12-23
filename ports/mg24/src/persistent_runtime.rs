

use crate::{
    media_layout::{self as layout, Domain},
    persistent_ctap::Dispatcher,
};
use core::{marker::PhantomPinned, mem::MaybeUninit, pin::Pin};
use manekey::{
    application::{
        ApplicationId, ObjectError,
        snapshot::{ObjectSnapshot, wrapped::WrappedSnapshot},
    },
    crypto_service::{entropy::EntropySource, key_wrap::SoftwareKey},
    presence::{PresenceObserver, UserPresence},
};
use manekey_platform_support::object_media::{
    Flash, SnapshotBanks, load_existing_root, page_stride::PageSlots,
};

type Logical<F> = PageSlots<F, 8192, 4096>;
pub type Snapshot<F> =
    ObjectSnapshot<WrappedSnapshot<SnapshotBanks<Logical<F>, 4096>, SoftwareKey, 4096>, 4032>;
pub type Pskeys<F> = crate::pskey_ffi::Owner<Snapshot<F>>;



pub const ITS_SLOTS: usize = 4;
pub type Uids<F> = crate::its_ffi::Owner<Snapshot<F>, ITS_SLOTS, 256>;
const _: () = assert!(matches!(
    manekey::application::snapshot::required_capacity(ITS_SLOTS, 256),
    Some(bytes) if bytes <= 4032
));







#[inline(never)]
fn initialize_pskeys<F: Flash>(
    slot: &mut MaybeUninit<Pskeys<F>>,
    banks: SnapshotBanks<Logical<F>, 4096>,
    root: &[u8; 32],
) -> Result<(), ObjectError> {
    let key = crate::media_bootstrap::wrapping_key(root, &crate::pskey::SNAPSHOT_CONTEXT)?;
    Pskeys::initialize_snapshot_in_place(
        slot,
        WrappedSnapshot::new(banks, key, crate::pskey::SNAPSHOT_CONTEXT),
        ApplicationId::Fido,
    )?;
    Ok(())
}
#[inline(never)]
fn initialize_its<F: Flash>(
    slot: &mut MaybeUninit<Uids<F>>,
    banks: SnapshotBanks<Logical<F>, 4096>,
    root: &[u8; 32],
) -> Result<(), ObjectError> {
    let key = crate::media_bootstrap::wrapping_key(root, &crate::its::SNAPSHOT_CONTEXT)?;
    Uids::initialize_snapshot_in_place(
        slot,
        WrappedSnapshot::new(banks, key, crate::its::SNAPSHOT_CONTEXT),
        ApplicationId::Fido,
    )
    .map_err(|_| ObjectError::Io)?;
    Ok(())
}

pub struct Context<F: Flash, P: UserPresence, E: EntropySource, O: PresenceObserver> {
    dispatcher: MaybeUninit<Dispatcher<F, P, E, O>>,
    pskeys: MaybeUninit<Pskeys<F>>,
    its: MaybeUninit<Uids<F>>,
    initialized: u8,
    _pin: PhantomPinned,
}
pub struct Parts<'a, F: Flash, P: UserPresence, E: EntropySource, O: PresenceObserver> {
    pub dispatcher: &'a mut Dispatcher<F, P, E, O>,
    pub pskeys: Pin<&'a mut Pskeys<F>>,
    pub its: Pin<&'a mut Uids<F>>,
}

pub struct Bound<'a, F: Flash, P: UserPresence, E: EntropySource, O: PresenceObserver> {
    pub dispatcher: &'a mut Dispatcher<F, P, E, O>,

    _its: crate::its_ffi::Binding<'a, Snapshot<F>, ITS_SLOTS, 256>,
    _pskeys: crate::pskey_ffi::Binding<'a, Snapshot<F>>,
}







impl<F: Flash, P: UserPresence, E: EntropySource, O: PresenceObserver> Bound<'_, F, P, E, O> {


    #[cfg(feature = "composite-tz-owner-offline")]
    pub fn pskey_binding(&self) -> &crate::pskey_ffi::Binding<'_, Snapshot<F>> {
        &self._pskeys
    }

    #[cfg(feature = "composite-tz-owner-offline")]
    pub fn dispatcher_and_pskeys(&mut self) -> (
        &mut Dispatcher<F, P, E, O>,
        &crate::pskey_ffi::Binding<'_, Snapshot<F>>,
    ) {
        (&mut *self.dispatcher, &self._pskeys)
    }











}
impl<'a, F: Flash, P: UserPresence, E: EntropySource, O: PresenceObserver> Parts<'a, F, P, E, O> {

















    pub unsafe fn bind(self) -> Result<Bound<'a, F, P, E, O>, ObjectError> {
        let pskeys = unsafe { self.pskeys.bind() }?;
        let its = unsafe { self.its.bind() }?;
        Ok(Bound {
            dispatcher: self.dispatcher,
            _its: its,
            _pskeys: pskeys,
        })
    }
}
impl<F: Flash + Clone, P: UserPresence, E: EntropySource, O: PresenceObserver> Context<F, P, E, O> {




    #[inline(never)]
    pub fn initialize<'a>(
        destination: &'a mut MaybeUninit<Self>,
        raw: F,
        root_domain: [u8; 8],
        presence: P,
        entropy: E,
        observer: O,
    ) -> Result<&'a mut Self, ObjectError> {
        if raw.capacity() != (layout::ITS_END - layout::MEDIA_START) as usize {
            return Err(ObjectError::Denied);
        }
        let logical = Logical::new(raw)?;
        let pskeys = SnapshotBanks::new(logical.clone(), layout::logical_region(Domain::Bond))?;
        let its = SnapshotBanks::new(logical.clone(), layout::its_logical_region())?;
        let root = load_existing_root(
            logical.clone(),
            layout::logical_region(Domain::Root),
            root_domain,
        )?;
        let pointer = destination.as_mut_ptr();
        unsafe {
            core::ptr::addr_of_mut!((*pointer).dispatcher).write(MaybeUninit::uninit());
            core::ptr::addr_of_mut!((*pointer).pskeys).write(MaybeUninit::uninit());
            core::ptr::addr_of_mut!((*pointer).its).write(MaybeUninit::uninit());
            core::ptr::addr_of_mut!((*pointer).initialized).write(0);
            core::ptr::addr_of_mut!((*pointer)._pin).write(PhantomPinned);
        }
        let value = unsafe { &mut *pointer };
        let result = (|| {
            crate::persistent_ctap::initialize(
                &mut value.dispatcher,
                logical,
                root_domain,
                presence,
                entropy,
                observer,
            )?;
            value.initialized |= 1;
            initialize_pskeys(&mut value.pskeys, pskeys, &root)?;
            value.initialized |= 2;
            initialize_its(&mut value.its, its, &root)?;
            value.initialized |= 4;
            Ok::<_, ObjectError>(())
        })();
        if let Err(error) = result {
            unsafe { core::ptr::drop_in_place(pointer) };
            return Err(error);
        }
        Ok(value)
    }


    pub fn parts(self: Pin<&mut Self>) -> Parts<'_, F, P, E, O> {

        let value = unsafe { self.get_unchecked_mut() };
        assert_eq!(value.initialized, 7);
        unsafe {
            Parts {
                dispatcher: value.dispatcher.assume_init_mut(),
                pskeys: Pin::new_unchecked(value.pskeys.assume_init_mut()),
                its: Pin::new_unchecked(value.its.assume_init_mut()),
            }
        }
    }
}
impl<F: Flash, P: UserPresence, E: EntropySource, O: PresenceObserver> Drop
    for Context<F, P, E, O>
{
    fn drop(&mut self) {
        unsafe {
            if self.initialized & 4 != 0 {
                self.its.assume_init_drop();
            }
            if self.initialized & 2 != 0 {
                self.pskeys.assume_init_drop();
            }
            if self.initialized & 1 != 0 {
                self.dispatcher.assume_init_drop();
            }
        }
    }
}
