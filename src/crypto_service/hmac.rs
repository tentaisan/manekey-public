
use super::hash::Sha256Backend;
use zeroize::Zeroizing;

const HMAC_PARTS_MAX: usize = 4;

/// Returns None on backend failure or more than four message parts.
pub fn hmac_sha256_with_hash<H: Sha256Backend>(
    hash: &mut H,
    key: &[u8],
    parts: &[&[u8]],
) -> Option<[u8; 32]> {
    if parts.len() > HMAC_PARTS_MAX {
        return None;
    }

    let mut key_block = Zeroizing::new([0u8; 64]);
    if key.len() > key_block.len() {
        let digest = Zeroizing::new(hash.digest(key).ok()?);
        key_block[..32].copy_from_slice(&digest[..]);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = Zeroizing::new([0x36; 64]);
    let mut outer_pad = Zeroizing::new([0x5c; 64]);
    for ((inner, outer), key) in inner_pad
        .iter_mut()
        .zip(outer_pad.iter_mut())
        .zip(key_block.iter())
    {
        *inner ^= *key;
        *outer ^= *key;
    }

    let mut inner_parts: [&[u8]; HMAC_PARTS_MAX + 1] = [&[]; 5];
    inner_parts[0] = &inner_pad[..];
    inner_parts[1..parts.len() + 1].copy_from_slice(parts);
    let inner = Zeroizing::new(hash.digest_parts(&inner_parts[..parts.len() + 1]).ok()?);
    hash.digest_parts(&[&outer_pad[..], &inner[..]]).ok()
}
