use crate::ctaphid::cbor;
use crate::ctaphid::pin_uv_auth::PinUvAuthProvider;

use super::capabilities::CURRENT;
use super::status;


pub(super) fn get_info<'a, A: PinUvAuthProvider>(
    pin_uv_auth: &mut A,
    buf: &'a mut [u8],
) -> &'a [u8] {
    get_info_with_transports(pin_uv_auth, buf, CURRENT.transports)
}

pub(super) fn get_info_with_transports<'a, A: PinUvAuthProvider>(
    pin_uv_auth: &mut A,
    buf: &'a mut [u8],
    transports: &[&[u8]],
) -> &'a [u8] {
    get_info_with_transports_and_algorithms(pin_uv_auth, buf, transports, false)
}

/// Writes configured capabilities; panics if the output buffer is too small.
pub(super) fn get_info_with_transports_and_algorithms<'a, A: PinUvAuthProvider>(
    pin_uv_auth: &mut A,
    buf: &'a mut [u8],
    transports: &[&[u8]],
    supports_ml_dsa_44: bool,
) -> &'a [u8] {
    get_info_with_provider_capabilities(
        pin_uv_auth,
        buf,
        transports,
        supports_ml_dsa_44,
        CURRENT.user_verification,
    )
}

pub(super) fn get_info_with_provider_capabilities<'a, A: PinUvAuthProvider>(
    pin_uv_auth: &mut A,
    buf: &'a mut [u8],
    transports: &[&[u8]],
    supports_ml_dsa_44: bool,
    supports_uv: bool,
) -> &'a [u8] {
    let algorithms = [
        crate::ctaphid::credential::CredentialAlgorithm::Es256,
        crate::ctaphid::credential::CredentialAlgorithm::MlDsa44,
    ];
    get_info_with_algorithm_list(
        pin_uv_auth,
        buf,
        transports,
        &algorithms[..if supports_ml_dsa_44 { 2 } else { 1 }],
        supports_uv,
        cfg!(feature = "hmac-secret"),
        false,
    )
}

pub(super) fn get_info_with_algorithm_list<'a, A: PinUvAuthProvider>(
    pin_uv_auth: &mut A,
    buf: &'a mut [u8],
    transports: &[&[u8]],
    algorithms: &[crate::ctaphid::credential::CredentialAlgorithm],
    supports_uv: bool,
    supports_prf: bool,
    supports_mc: bool,
) -> &'a [u8] {
    get_info_with_ui_capabilities(
        pin_uv_auth,
        buf,
        transports,
        algorithms,
        supports_uv,
        supports_prf,
        supports_mc,
        false,
    )
}

pub(super) fn get_info_with_ui_capabilities<'a, A: PinUvAuthProvider>(
    pin_uv_auth: &mut A,
    buf: &'a mut [u8],
    transports: &[&[u8]],
    algorithms: &[crate::ctaphid::credential::CredentialAlgorithm],
    supports_uv: bool,
    supports_prf: bool,
    supports_mc: bool,
    supports_hold: bool,
) -> &'a [u8] {
    let supports_client_pin =
        !cfg!(feature = "ctap2-no-client-pin") && pin_uv_auth.supports_pin_setting();
    let supports_credential_management =
        supports_client_pin && !cfg!(feature = "ctap2-no-credential-management");

    let supports_cred_protect = supports_client_pin || supports_uv;
    let supports_cred_blob = cfg!(feature = "cred-blob") && supports_cred_protect;
    let supports_persistent = cfg!(feature = "persistent-puat-experimental")
        && supports_credential_management
        && supports_client_pin
        && pin_uv_auth.supports_persistent_pin_uv_auth_token();
    let supports_policy = supports_client_pin && pin_uv_auth.supports_pin_policy();
    let supports_complexity = supports_policy && pin_uv_auth.supports_pin_complexity();
    let supports_long_touch = supports_policy && supports_hold;
    let policy = match pin_uv_auth.policy_state() {
        Ok(policy) => policy,
        Err(_) => {
            buf[0] = status::OTHER;
            return &buf[..1];
        }
    };
    let mut w = cbor::Writer::new(buf);

    w.write_raw_u8(status::OK).unwrap();

    w.write_map_len(
        9 + u8::from(supports_client_pin)
            + u8::from(supports_cred_blob)
            + u8::from(supports_policy) * 4
            + u8::from(supports_complexity)
            + u8::from(supports_long_touch),
    )
    .unwrap();

    w.write_uint(1).unwrap();
    w.write_array_len(CURRENT.versions.len() as u8).unwrap();
    for version in CURRENT.versions {
        w.write_text(version).unwrap();
    }



    w.write_uint(2).unwrap();
    let extensions: [(&[u8], bool); 5] = [
        (b"minPinLength", supports_policy),
        (
            b"hmac-secret",
            cfg!(feature = "hmac-secret")
                && supports_prf
                && !pin_uv_auth.supported_pin_protocols().is_empty(),
        ),
        (b"credBlob", supports_cred_blob),
        (b"credProtect", supports_cred_protect),
        (
            b"hmac-secret-mc",
            CURRENT.supports_make_credential_prf() && supports_mc && supports_prf,
        ),
    ];
    w.write_array_len(extensions.iter().filter(|(_, enabled)| *enabled).count() as u8)
        .unwrap();
    for (extension, enabled) in extensions {
        if !enabled {
            continue;
        }
        w.write_text(extension).unwrap();
    }

    w.write_uint(3).unwrap();
    w.write_bytes(&CURRENT.aaguid).unwrap();

    w.write_uint(4).unwrap();
    w.write_map_len(
        2 + u8::from(supports_uv)
            + (u8::from(supports_client_pin) * 2)
            + u8::from(supports_credential_management)
            + u8::from(supports_persistent)
            + u8::from(supports_policy) * 2,
    )
    .unwrap();


    w.write_text(b"rk").unwrap();
    w.write_bool(CURRENT.resident_key).unwrap();

    w.write_text(b"up").unwrap();
    w.write_bool(CURRENT.user_presence).unwrap();

    if supports_uv {
        w.write_text(b"uv").unwrap();
        w.write_bool(true).unwrap();
    }

    if supports_client_pin {


        if supports_credential_management {
            w.write_text(b"credMgmt").unwrap();
            w.write_bool(true).unwrap();
        }

        if supports_policy {
            w.write_text(b"authnrCfg").unwrap();
            w.write_bool(true).unwrap();
        }
        w.write_text(b"clientPin").unwrap();
        w.write_bool(pin_uv_auth.pin_is_set()).unwrap();

        if supports_persistent {
            w.write_text(b"perCredMgmtRO").unwrap();
            w.write_bool(true).unwrap();
        }
        w.write_text(b"pinUvAuthToken").unwrap();
        w.write_bool(true).unwrap();
        if supports_policy {
            w.write_text(b"setMinPINLength").unwrap();
            w.write_bool(true).unwrap();
        }
    }

    w.write_uint(5).unwrap();


    w.write_uint(CURRENT.max_message_size() as u64).unwrap();

    if supports_client_pin {
        w.write_uint(6).unwrap();
        let protocols = pin_uv_auth.supported_pin_protocols();
        w.write_array_len(protocols.len() as u8).unwrap();
        for &protocol in protocols {
            w.write_uint(protocol as u64).unwrap();
        }
    }

    w.write_uint(7).unwrap();
    w.write_uint(CURRENT.max_credential_count() as u64).unwrap();

    w.write_uint(8).unwrap();
    w.write_uint(CURRENT.max_credential_id_length() as u64)
        .unwrap();

    w.write_uint(9).unwrap();
    w.write_array_len(transports.len() as u8).unwrap();
    for transport in transports {
        w.write_text(transport).unwrap();
    }

    w.write_uint(10).unwrap();
    w.write_array_len(algorithms.len() as u8).unwrap();
    for algorithm in algorithms {
        write_pub_key_cred_param(&mut w, algorithm.cose_algorithm()).unwrap();
    }

    if supports_policy {
        w.write_uint(12).unwrap();
        w.write_bool(policy.force_change).unwrap();
        w.write_uint(13).unwrap();
        w.write_uint(u64::from(policy.minimum_length)).unwrap();
    }
    if supports_cred_blob {
        w.write_uint(15).unwrap();
        w.write_uint(CURRENT.max_cred_blob_length() as u64).unwrap();
    }

    if supports_policy {
        w.write_uint(16).unwrap();
        w.write_uint(0).unwrap();
    }
    if supports_long_touch {
        w.write_uint(24).unwrap();
        w.write_bool(policy.long_touch_reset).unwrap();
    }
    if supports_complexity {
        w.write_uint(27).unwrap();
        w.write_bool(policy.complexity).unwrap();
    }
    if supports_policy {
        w.write_uint(31).unwrap();
        w.write_array_len(if supports_long_touch { 2 } else { 1 })
            .unwrap();
        w.write_uint(3).unwrap();
        if supports_long_touch {
            w.write_uint(4).unwrap();
        }
    }

    w.finish()
}

fn write_pub_key_cred_param(w: &mut cbor::Writer<'_>, algorithm: i32) -> Option<()> {
    w.write_map_len(2)?;

    w.write_text(b"alg")?;
    w.write_negint(algorithm)?;

    w.write_text(b"type")?;
    w.write_text(b"public-key")?;

    Some(())
}
