use super::{
    request::{self, PinUvAuth},
    status,
};
use crate::ctaphid::{
    cbor,
    pin_uv_auth::{PERMISSION_AUTHENTICATOR_CONFIGURATION, PinUvAuthProvider},
};

#[cfg_attr(
    any(
        feature = "ctaphid-small-message-buffers",
        feature = "ctap-outlined-handlers",
        feature = "experimental-ml-dsa-mldsa-native"
    ),
    inline(never)
)]
pub(super) fn configure<A: PinUvAuthProvider>(
    data: &[u8],
    provider: &mut A,
    supports_hold: bool,
) -> Result<(), u8> {
    if !provider.supports_pin_policy() {
        return Err(status::INVALID_COMMAND);
    }
    let mut r = cbor::Reader::new(data);
    let count = request::read_typed_map_len(&mut r).map_err(request::error_status)?;
    let (mut sub, mut params, mut protocol, mut auth) = (None, None, None, None);
    let mut seen = 0u8;
    for _ in 0..count {
        let key = request::read_typed_uint(&mut r).map_err(request::error_status)?;
        if (1..=4).contains(&key) {
            let bit = 1 << key;
            if seen & bit != 0 {
                return Err(status::INVALID_CBOR);
            }
            seen |= bit;
        }
        match key {
            1 => sub = Some(request::read_typed_uint(&mut r).map_err(request::error_status)?),
            2 => {
                let encoded = r.read_encoded_value().ok_or(status::INVALID_CBOR)?;
                let mut value = cbor::Reader::new(encoded);
                request::read_typed_map_len(&mut value).map_err(request::error_status)?;
                params = Some(encoded);
            }
            3 => protocol = Some(request::read_typed_uint(&mut r).map_err(request::error_status)?),
            4 => auth = Some(request::read_typed_bytes(&mut r).map_err(request::error_status)?),
            _ => {
                r.skip_value().ok_or(status::INVALID_CBOR)?;
            }
        }
    }
    if !r.remaining().is_empty() {
        return Err(status::INVALID_CBOR);
    }
    let sub = sub.ok_or(status::MISSING_PARAMETER)?;
    if sub != 3 && !(sub == 4 && supports_hold) {
        return Err(status::INVALID_PARAMETER);
    }
    if provider.pin_is_set() {
        let params = params.unwrap_or(&[]);
        let mut message = [0xff; 2048];
        if params.len() > message.len() - 34 {
            return Err(status::INVALID_LENGTH);
        }
        message[32] = 0x0d;
        message[33] = sub as u8;
        message[34..34 + params.len()].copy_from_slice(params);
        request::verify_pin_uv_auth_message(
            &PinUvAuth {
                param: auth,
                protocol,
            },
            provider,
            &message[..34 + params.len()],
            PERMISSION_AUTHENTICATOR_CONFIGURATION,
            None,
            true,
        )?;
    }
    let mut policy = provider.policy_state().map_err(|_| status::OTHER)?;
    if sub == 4 {
        policy.long_touch_reset = true;
    } else {
        let mut values = cbor::Reader::new(params.unwrap_or(&[0xa0]));
        let count = request::read_typed_map_len(&mut values).map_err(request::error_status)?;
        let mut seen = 0u8;
        for _ in 0..count {
            let key = request::read_typed_uint(&mut values).map_err(request::error_status)?;
            if (1..=4).contains(&key) {
                if seen & (1 << key) != 0 {
                    return Err(status::INVALID_CBOR);
                }
                seen |= 1 << key;
            }
            match key {
                1 => {
                    let min =
                        request::read_typed_uint(&mut values).map_err(request::error_status)?;
                    if min < u64::from(policy.minimum_length) || min > 63 {
                        return Err(status::PIN_POLICY_VIOLATION);
                    }
                    policy.minimum_length = min as u8;
                }
                // No RP disclosure support; never silently retain an unimplemented allowlist.
                2 => {
                    let count = request::read_typed_array_len(&mut values)
                        .map_err(request::error_status)?;
                    if count != 0 {
                        return Err(0x15);
                    }
                }
                3 => {
                    if request::read_typed_bool(&mut values).map_err(request::error_status)?
                        && provider.pin_is_set()
                    {
                        policy.force_change = true;
                    }
                }
                4 => {
                    let enabled =
                        request::read_typed_bool(&mut values).map_err(request::error_status)?;
                    if provider.supports_pin_complexity() && enabled {
                        if !policy.complexity && provider.pin_is_set() {
                            policy.force_change = true;
                        }
                        policy.complexity = true;
                    }
                }
                _ => {
                    values.skip_value().ok_or(status::INVALID_CBOR)?;
                }
            }
        }
        if provider.pin_is_set()
            && policy
                .pin_length
                .map_or(policy.minimum_length > 4, |length| {
                    length < policy.minimum_length
                })
        {
            policy.force_change = true;
        }
    }
    provider
        .store_policy_state(policy)
        .map_err(|_| status::OTHER)
}
