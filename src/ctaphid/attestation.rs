use crate::ctaphid::cbor;



pub fn write_attestation_object_in_place<T>(
    w: &mut cbor::Writer<'_>,
    algorithm: Option<i32>,
    auth_data_max_len: usize,
    signature_max_len: usize,
    context: &mut T,
    make_auth_data: impl FnOnce(&mut T, &mut [u8]) -> Option<usize>,
    sign: impl FnOnce(&mut T, &[u8], &mut [u8]) -> Option<usize>,
) -> Option<()> {
    w.write_map_len(3)?;
    w.write_uint(1)?;
    w.write_text(if algorithm.is_some() {
        b"packed"
    } else {
        b"none"
    })?;
    w.write_uint(2)?;
    let mut auth_len = 0;
    w.write_bytes_generated(auth_data_max_len, |out| {
        auth_len = make_auth_data(context, out)?;
        Some(auth_len)
    })?;
    let auth_end = w.written_len();
    w.write_uint(3)?;
    if let Some(algorithm) = algorithm {
        w.write_map_len(2)?;
        w.write_text(b"alg")?;
        w.write_negint(algorithm)?;
        w.write_text(b"sig")?;
        w.write_bytes_generated_with_prefix(signature_max_len, |prefix, out| {
            sign(
                context,
                prefix.get(auth_end.checked_sub(auth_len)?..auth_end)?,
                out,
            )
        })?;
    } else {
        w.write_map_len(0)?;
    }
    Some(())
}


pub fn write_none_attestation_object(w: &mut cbor::Writer<'_>, auth_data: &[u8]) -> Option<()> {
    w.write_map_len(3)?;
    w.write_uint(1)?;
    w.write_text(b"none")?;
    w.write_uint(2)?;
    w.write_bytes(auth_data)?;
    w.write_uint(3)?;
    w.write_map_len(0)
}






pub fn write_packed_attestation_object(
    w: &mut cbor::Writer<'_>,
    auth_data: &[u8],
    signature: &[u8],
) -> Option<()> {
    write_packed_attestation_object_with_algorithm(w, auth_data, signature, -7)
}


/// Writes self attestation without a device or manufacturer identity certificate.
pub fn write_packed_attestation_object_with_algorithm(
    w: &mut cbor::Writer<'_>,
    auth_data: &[u8],
    signature: &[u8],
    cose_algorithm: i32,
) -> Option<()> {
    write_packed_attestation_object_generated(
        w,
        auth_data,
        cose_algorithm,
        signature.len(),
        |out| {
            out.get_mut(..signature.len())?.copy_from_slice(signature);
            Some(signature.len())
        },
    )
}


pub fn write_packed_attestation_object_generated(
    w: &mut cbor::Writer<'_>,
    auth_data: &[u8],
    cose_algorithm: i32,
    signature_max_len: usize,
    sign: impl FnOnce(&mut [u8]) -> Option<usize>,
) -> Option<()> {

    w.write_map_len(3)?;

    w.write_uint(1)?;
    w.write_text(b"packed")?;

    w.write_uint(2)?;
    w.write_bytes(auth_data)?;

    w.write_uint(3)?;
    w.write_map_len(2)?;

    w.write_text(b"alg")?;
    w.write_negint(cose_algorithm)?;

    w.write_text(b"sig")?;
    w.write_bytes_generated(signature_max_len, sign)?;

    Some(())
}
