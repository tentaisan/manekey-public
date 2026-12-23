
use crate::storage::SharedFlash;










// MPU startup calls this before enabling the user-mode flash region; setup resets on completion.
#[cfg_attr(all(feature = "f411-standalone-blank", feature = "mpu-layout"), unsafe(link_section = ".f411_setup_text"))]
#[cfg_attr(all(feature = "f411-standalone-blank", feature = "mpu-layout"), inline(never))]
pub fn run(
    flash: &'static SharedFlash,
    presence: &mut impl manekey::presence::UserPresence,
    entropy: crate::composite_runtime::SharedEntropy,
    led: &mut embassy_stm32::gpio::Output<'static>,
) -> ! {
    use manekey::{
        application::ApplicationId,
        authorization::{AuthorizationSession, request_queue::Status},
        presence::{PresenceCondition, PresenceStatus},
    };
    use crate::{composite_runtime::Clock, mpu_usb::setup_pump};
    #[cfg(all(not(feature = "f411-composite-physical-provider"), not(feature = "f411-blank-fresh-root-core")))]
    use crate::composite_runtime::ManagedMedia;
    loop {
        crate::mpu_usb::pump();
        setup_pump::expire_partial();
        let Some(request) = setup_pump::QUEUE.take() else { continue };







        if !presence.begin_confirmation(PresenceCondition::Touch) {
            let (owner, ticket) = (request.owner, request.ticket);
            drop(request);
            setup_pump::QUEUE.complete(owner, ticket, Status::Denied);
            continue;
        }
        led.set_high();
        let approved = loop {
            crate::mpu_usb::pump();
            setup_pump::expire_partial();
            if !setup_pump::QUEUE.is_live(request.owner, request.ticket) {
                presence.cancel();
                break false;
            }
            match presence.poll() {
                PresenceStatus::Confirmed => break true,
                PresenceStatus::Pending => continue,
                _ => break false,
            }
        };
        led.set_low();
        if !approved {
            let (owner, ticket) = (request.owner, request.ticket);
            drop(request);
            setup_pump::QUEUE.complete(owner, ticket, Status::Denied);
            continue;
        }
        if !setup_pump::reset_handoff_qualified() {
            let (owner, ticket) = (request.owner, request.ticket);
            drop(request);
            setup_pump::QUEUE.complete(owner, ticket, Status::Failed);
            continue;
        }
        #[cfg(not(feature = "f411-blank-fresh-root-core"))]
        let root = match crate::storage::existing_device_secret(flash) {
            Ok(root) => zeroize::Zeroizing::new(root),
            Err(_) => {
                let (owner, ticket) = (request.owner, request.ticket);
                drop(request);
                setup_pump::QUEUE.complete(owner, ticket, Status::Failed);
                continue;
            }
        };
        let piv = AuthorizationSession::new(ApplicationId::Piv, 1);
        let pgp = AuthorizationSession::new(ApplicationId::OpenPgp, 2);
        let now = embassy_time::Instant::now().as_millis();
        let piv_grant = crate::composite_runtime::migration_presence_grant(&piv, now);
        let pgp_grant = crate::composite_runtime::migration_presence_grant(&pgp, now);





        let result = match (piv_grant, pgp_grant) {
            #[cfg(all(feature = "f411-composite-physical-provider", not(any(feature = "f411-blank-setup-experimental", feature = "f411-blank-fresh-root-core"))))]
            (Ok(piv_grant), Ok(pgp_grant)) => crate::composite_runtime::with_migration_media(flash, |media| {
                crate::composite_shared::migrate_request_and_cutover(
                    media, &root, &setup_pump::QUEUE, &request, entropy, Clock,
                    manekey_mbedtls_rsa::MbedRsa::new(entropy), &piv, piv_grant, &pgp, pgp_grant,
                )
            }),
            #[cfg(all(not(feature = "f411-composite-physical-provider"), not(any(feature = "f411-blank-setup-experimental", feature = "f411-blank-fresh-root-core"))))]
            (Ok(piv_grant), Ok(pgp_grant)) => crate::composite_shared::migrate_request_and_cutover(
                &ManagedMedia(flash), &root, &setup_pump::QUEUE, &request, entropy, Clock,
                manekey_mbedtls_rsa::MbedRsa::new(entropy), &piv, piv_grant, &pgp, pgp_grant,
            ),
            #[cfg(all(feature = "f411-composite-physical-provider", feature = "f411-blank-setup-experimental", not(feature = "f411-blank-fresh-root-core")))]
            (Ok(piv_grant), Ok(pgp_grant)) => crate::composite_runtime::with_migration_media(flash, |media| {
                crate::composite_shared::initialize_blank_request(
                    &crate::composite_runtime::BlankSetupMedia { flash, inner: media },
                    &root, &setup_pump::QUEUE, &request, entropy, Clock,
                    manekey_mbedtls_rsa::MbedRsa::new(entropy), &piv, piv_grant, &pgp, pgp_grant,
                )
            }),
            #[cfg(all(not(feature = "f411-composite-physical-provider"), feature = "f411-blank-setup-experimental", not(feature = "f411-blank-fresh-root-core")))]
            (Ok(piv_grant), Ok(pgp_grant)) => crate::composite_shared::initialize_blank_request(
                &crate::composite_runtime::BlankSetupMedia { flash, inner: &ManagedMedia(flash) },
                &root, &setup_pump::QUEUE, &request, entropy, Clock,
                manekey_mbedtls_rsa::MbedRsa::new(entropy), &piv, piv_grant, &pgp, pgp_grant,
            ),
            #[cfg(feature = "f411-blank-fresh-root-core")]
            (Ok(piv_grant), Ok(pgp_grant)) => crate::composite_runtime::initialize_blank_fresh(
                flash, &setup_pump::QUEUE, &request, entropy, Clock,
                manekey_mbedtls_rsa::MbedRsa::new(entropy), &piv, piv_grant, &pgp, pgp_grant,
            ),
            _ => Err(manekey::application::ObjectError::Denied),
        };














        piv.finish();
        pgp.finish();
        let (owner, ticket) = (request.owner, request.ticket);
        drop(request);
        #[cfg(not(feature = "f411-blank-fresh-root-core"))]
        drop(root);
        if result.is_ok() && setup_pump::QUEUE.seal_after_success(owner, ticket) {
            loop {
                crate::mpu_usb::pump();
                setup_pump::expire_partial();
                let (_, _, current) = setup_pump::QUEUE.composite_setup_observation();
                if current != Some(ticket) { break; }
                setup_pump::reset_if_finished(ticket);
            }
            continue;
        }
        setup_pump::QUEUE.complete(owner, ticket, Status::Failed);
    }
}
