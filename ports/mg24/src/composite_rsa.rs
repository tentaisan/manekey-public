
use manekey::{
    application::ObjectError,
    crypto_service::{entropy::EntropySource, rsa::RsaPrivateOperations},
};
use manekey_platform_support::{
    composite::{self, Applications, NoObserver},
    object_media::{Flash, applications, binding::Binding, page_stride::PageSlots},
};

type Logical<F> = PageSlots<F, 8192, 4096>;
pub type Existing<F, E, C, R> = crate::composite_existing::Existing<F, E, C, R>;


















pub fn open_existing<F, E, C, R>(
    raw: F,
    piv_entropy: E,
    pgp_entropy: E,
    clock: C,
    piv_rsa: R,
    pgp_rsa: R,
) -> Result<Existing<F, E, C, R>, ObjectError>
where
    F: Flash + Clone,
    E: EntropySource,
    C: manekey::authorization::AuthorizationClock,
    R: RsaPrivateOperations,
{
    if raw.capacity() != (crate::composite_layout::END - crate::composite_layout::START) as usize {
        return Err(ObjectError::Denied);
    }
    let flash = Logical::new(raw)?;
    let (piv_layout, pgp_layout) = crate::composite_layout::logical_layouts();
    let piv = applications::open_piv(
        flash.clone(),
        Binding::<4096, 3072>::new(piv_layout),
        piv_entropy,
        clock,
        piv_rsa,
        false,
    )?;
    let pgp = applications::open_existing_openpgp(
        flash,
        Binding::<8192, 6144>::new(pgp_layout),
        pgp_entropy,
        pgp_rsa,
    )?;
    Ok(manekey::boundary::direct_apdu::DirectApdu::new(
        composite::router::<_, _, NoObserver, 512>(),
        Applications::new(piv, pgp),
    ))
}
