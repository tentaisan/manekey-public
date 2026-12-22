


extern crate alloc;

use alloc::boxed::Box;
use core::mem::MaybeUninit;



use manekey::{
    application::ObjectError,
    authorization::AuthorizationClock,
    crypto_service::{entropy::EntropySource, rsa::NoRsa},
};
use manekey_platform_support::{
    composite,
    object_media::{Flash, applications, binding::Binding},
};

use crate::media::{Nvmc, composite_card_layouts};

type Piv<F, E, C> = applications::Piv<F, E, C, NoRsa, 4096, 3072>;
type OpenPgp<F, E> = applications::OpenPgp<F, E, NoRsa, 8192, 6144>;

#[cfg(feature = "single-apdu-owner-probe")]
pub use manekey_platform_support::boxed_apdu::BoxedHandler;

#[cfg(feature = "single-apdu-owner-probe")]
pub type PivOnlyOwner<F, E, C> = manekey::boundary::direct_apdu::DirectApdu<
    composite::PivOnlyHandler<
        BoxedHandler<
            manekey::frontend::apdu::ChainedApduHandler<manekey::piv::PivApplication<512>, 512>,
        >,
    >,
    composite::PivOnly<Box<Piv<F, E, C>>>,
>;
#[cfg(feature = "single-apdu-owner-probe")]
pub type OpenPgpOnlyOwner<F, E> = manekey::boundary::direct_apdu::DirectApdu<
    composite::OpenPgpOnlyHandler<
        BoxedHandler<
            manekey::frontend::apdu::ChainedApduHandler<
                manekey::openpgp::OpenPgpApplication<512>,
                512,
            >,
        >,
    >,
    composite::OpenPgpOnly<Box<OpenPgp<F, E>>>,
>;

#[cfg(feature = "single-apdu-owner-probe")]
pub fn open_piv_only_owner<F: Flash + Clone, E: EntropySource, C: AuthorizationClock>(
    flash: F,
    entropy: E,
    clock: C,
) -> Result<PivOnlyOwner<F, E, C>, ObjectError> {
    let handler = manekey::piv::PivApplication::<512>::new(manekey::piv::Interface::Contact)
        .with_chaining::<512>();
    Ok(manekey::boundary::direct_apdu::DirectApdu::new(
        composite::PivOnlyHandler(BoxedHandler(handler)),
        composite::PivOnly::new(open_piv_only(flash, entropy, clock)?),
    ))
}

#[cfg(feature = "single-apdu-owner-probe")]
pub fn open_openpgp_only_owner<F: Flash + Clone, E: EntropySource>(
    flash: F,
    entropy: E,
) -> Result<OpenPgpOnlyOwner<F, E>, ObjectError> {
    let handler = manekey::openpgp::OpenPgpApplication::<512>::new().with_chaining::<512>();
    Ok(manekey::boundary::direct_apdu::DirectApdu::new(
        composite::OpenPgpOnlyHandler(BoxedHandler(handler)),
        composite::OpenPgpOnly::new(open_openpgp_only(flash, entropy)?),
    ))
}

#[cfg(feature = "single-apdu-owner-probe")]
pub fn open_piv_only_owner_in_place<
    'a,
    F: Flash + Clone,
    E: EntropySource,
    C: AuthorizationClock,
>(
    destination: &'a mut MaybeUninit<PivOnlyOwner<F, E, C>>,
    flash: F,
    entropy: E,
    clock: C,
) -> Result<&'a mut PivOnlyOwner<F, E, C>, ObjectError> {
    let backend = open_piv_only(flash, entropy, clock)?;
    let handler = manekey::piv::PivApplication::<512>::new(manekey::piv::Interface::Contact)
        .with_chaining::<512>();
    Ok(manekey::boundary::direct_apdu::DirectApdu::init_in_place(
        destination,
        composite::PivOnlyHandler(BoxedHandler(handler)),
        composite::PivOnly::new(backend),
    ))
}

#[cfg(feature = "single-apdu-owner-probe")]
pub fn open_openpgp_only_owner_in_place<'a, F: Flash + Clone, E: EntropySource>(
    destination: &'a mut MaybeUninit<OpenPgpOnlyOwner<F, E>>,
    flash: F,
    entropy: E,
) -> Result<&'a mut OpenPgpOnlyOwner<F, E>, ObjectError> {
    let backend = open_openpgp_only(flash, entropy)?;
    let handler = manekey::openpgp::OpenPgpApplication::<512>::new().with_chaining::<512>();
    Ok(manekey::boundary::direct_apdu::DirectApdu::init_in_place(
        destination,
        composite::OpenPgpOnlyHandler(BoxedHandler(handler)),
        composite::OpenPgpOnly::new(backend),
    ))
}


pub fn open_piv_only<F: Flash + Clone, E: EntropySource, C: AuthorizationClock>(
    flash: F,
    entropy: E,
    clock: C,
) -> Result<Box<Piv<F, E, C>>, ObjectError> {
    let (layout, _) = composite_card_layouts();
    applications::open_piv::<_, _, _, _, 4096, 3072>(
        flash,
        Binding::new(layout),
        entropy,
        clock,
        NoRsa,
        false,
    )
}


pub fn open_openpgp_only<F: Flash + Clone, E: EntropySource>(
    flash: F,
    entropy: E,
) -> Result<Box<OpenPgp<F, E>>, ObjectError> {
    let (_, layout) = composite_card_layouts();
    applications::open_existing_openpgp_ecc::<_, _, 8192, 6144>(
        flash,
        Binding::new(layout),
        entropy,
    )
}
pub type TaskWorker<E, C, F = Nvmc> = manekey::boundary::apdu_mailbox::Worker<
    composite::Router<Piv<F, E, C>, OpenPgp<F, E>, composite::NoObserver, 512, 512>,
    composite::Applications<Piv<F, E, C>, OpenPgp<F, E>>,
    512,
    512,
    manekey::boundary::mailbox::CompactWorkerSession<'static, 512, 512, 512>,
    0,
>;
pub type Owner<E, C, F = Nvmc> = manekey::boundary::direct_apdu::DirectApdu<
    composite::Router<Piv<F, E, C>, OpenPgp<F, E>, composite::NoObserver, 512, 512>,
    composite::Applications<Piv<F, E, C>, OpenPgp<F, E>>,
>;


pub fn open_existing<E: EntropySource, C: AuthorizationClock>(
    piv_entropy: E,
    openpgp_entropy: E,
    clock: C,
) -> Result<Owner<E, C>, ObjectError> {
    open_existing_with_flash(Nvmc, piv_entropy, openpgp_entropy, clock)
}


#[inline(never)]
pub fn open_task_worker_in_place<'a, E: EntropySource, C: AuthorizationClock>(
    destination: &'a mut MaybeUninit<TaskWorker<E, C>>,
    piv_entropy: E,
    openpgp_entropy: E,
    clock: C,
) -> Result<&'a mut TaskWorker<E, C>, ObjectError> {
    open_task_worker_in_place_with_flash(destination, Nvmc, piv_entropy, openpgp_entropy, clock)
}


#[inline(never)]
pub fn open_task_worker_in_place_with_flash<
    'a,
    F: Flash + Clone,
    E: EntropySource,
    C: AuthorizationClock,
>(
    destination: &'a mut MaybeUninit<TaskWorker<E, C, F>>,
    flash: F,
    piv_entropy: E,
    openpgp_entropy: E,
    clock: C,
) -> Result<&'a mut TaskWorker<E, C, F>, ObjectError> {
    let (piv, openpgp) = open_parts(flash, piv_entropy, openpgp_entropy, clock)?;
    Ok(TaskWorker::init_in_place(
        destination,
        composite::router_with_chaining_capacity::<_, _, composite::NoObserver, 512, 512>(),
        composite::Applications::new(piv, openpgp),
    ))
}


pub fn open_existing_with_flash<F: Flash + Clone, E: EntropySource, C: AuthorizationClock>(
    flash: F,
    piv_entropy: E,
    openpgp_entropy: E,
    clock: C,
) -> Result<Owner<E, C, F>, ObjectError> {
    let (piv, openpgp) = open_parts(flash, piv_entropy, openpgp_entropy, clock)?;
    Ok(composite::direct::<_, _, composite::NoObserver, 512, 512>(
        piv, openpgp,
    ))
}

#[inline(never)]
pub fn open_existing_in_place<'a, E: EntropySource, C: AuthorizationClock>(
    destination: &'a mut MaybeUninit<Owner<E, C>>,
    piv_entropy: E,
    openpgp_entropy: E,
    clock: C,
) -> Result<&'a mut Owner<E, C>, ObjectError> {
    open_existing_in_place_with_flash(destination, Nvmc, piv_entropy, openpgp_entropy, clock)
}


#[inline(never)]
pub fn open_existing_in_place_with_flash<
    'a,
    F: Flash + Clone,
    E: EntropySource,
    C: AuthorizationClock,
>(
    destination: &'a mut MaybeUninit<Owner<E, C, F>>,
    flash: F,
    piv_entropy: E,
    openpgp_entropy: E,
    clock: C,
) -> Result<&'a mut Owner<E, C, F>, ObjectError> {
    let (piv, openpgp) = open_parts(flash, piv_entropy, openpgp_entropy, clock)?;
    let router =
        composite::router_with_chaining_capacity::<_, _, composite::NoObserver, 512, 512>();
    Ok(Owner::init_in_place(
        destination,
        router,
        composite::Applications::new(piv, openpgp),
    ))
}

#[inline(never)]
fn open_parts<F: Flash + Clone, E: EntropySource, C: AuthorizationClock>(
    flash: F,
    piv_entropy: E,
    openpgp_entropy: E,
    clock: C,
) -> Result<(Box<Piv<F, E, C>>, Box<OpenPgp<F, E>>), ObjectError> {


    let (piv_layout, openpgp_layout) = composite_card_layouts();
    let piv = applications::open_piv::<_, _, _, _, 4096, 3072>(
        flash.clone(),
        Binding::new(piv_layout),
        piv_entropy,
        clock,
        NoRsa,
        false,
    )?;


    let openpgp = applications::open_existing_openpgp_ecc::<_, _, 8192, 6144>(
        flash,
        Binding::new(openpgp_layout),
        openpgp_entropy,
    )?;


    Ok((piv, openpgp))
}
