

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlvError {
    Truncated,
    InvalidTag,
    UnsupportedLength,
    Duplicate,
    BufferTooSmall,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tlv<'a> {
    pub tag: u32,
    pub value: &'a [u8],
}


pub fn take(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), TlvError> {
    let first = *input.first().ok_or(TlvError::Truncated)?;
    if first == 0 || first == 0xff {
        return Err(TlvError::InvalidTag);
    }
    let mut tag = first as u32;
    let mut offset = 1;
    if first & 0x1f == 0x1f {
        loop {
            let byte = *input.get(offset).ok_or(TlvError::Truncated)?;
            if offset == 1 && byte & 0x7f == 0 {
                return Err(TlvError::InvalidTag);
            }
            tag = (tag << 8) | byte as u32;
            offset += 1;
            if byte & 0x80 == 0 {
                break;
            }
            if offset == 3 {
                return Err(TlvError::InvalidTag);
            }
        }
    }
    let marker = *input.get(offset).ok_or(TlvError::Truncated)?;
    offset += 1;
    let length = if marker < 0x80 {
        marker as usize
    } else {
        let count = (marker & 0x7f) as usize;
        if !(1..=2).contains(&count) {
            return Err(TlvError::UnsupportedLength);
        }
        let bytes = input
            .get(offset..offset + count)
            .ok_or(TlvError::Truncated)?;
        offset += count;
        bytes
            .iter()
            .fold(0usize, |len, byte| (len << 8) | *byte as usize)
    };
    let value = input
        .get(offset..offset + length)
        .ok_or(TlvError::Truncated)?;
    Ok((Tlv { tag, value }, &input[offset + length..]))
}


pub fn unique(mut input: &[u8], tag: u32) -> Result<Option<&[u8]>, TlvError> {
    let mut value = None;
    while !input.is_empty() {
        let (field, rest) = take(input)?;
        if field.tag == tag {
            if value.is_some() {
                return Err(TlvError::Duplicate);
            }
            value = Some(field.value);
        }
        input = rest;
    }
    Ok(value)
}


pub fn write(tag: u32, value: &[u8], output: &mut [u8]) -> Result<usize, TlvError> {
    let mut header = [0; 6];
    let header_len = write_header(tag, value.len(), &mut header)?;
    let total = header_len + value.len();
    if output.len() < total {
        return Err(TlvError::BufferTooSmall);
    }
    output[..header_len].copy_from_slice(&header[..header_len]);
    output[header_len..total].copy_from_slice(value);
    Ok(total)
}


pub fn write_header(tag: u32, length: usize, output: &mut [u8]) -> Result<usize, TlvError> {
    let encoded = tag.to_be_bytes();
    let start = encoded
        .iter()
        .position(|byte| *byte != 0)
        .ok_or(TlvError::InvalidTag)?;
    let tag_bytes = &encoded[start..];
    let mut header = [0u8; 6];
    if tag_bytes.len() > 3 {
        return Err(TlvError::InvalidTag);
    }
    header[..tag_bytes.len()].copy_from_slice(tag_bytes);
    let offset = tag_bytes.len();
    let length_bytes = if length < 128 {
        header[offset] = length as u8;
        1
    } else if length <= 255 {
        header[offset..offset + 2].copy_from_slice(&[0x81, length as u8]);
        2
    } else if length <= 65535 {
        header[offset] = 0x82;
        header[offset + 1..offset + 3].copy_from_slice(&(length as u16).to_be_bytes());
        3
    } else {
        return Err(TlvError::UnsupportedLength);
    };
    // Validate tag shape with a zero-length field before touching caller output.
    let mut tag_check = [0; 4];
    tag_check[..offset].copy_from_slice(tag_bytes);
    let (_, rest) = take(&tag_check[..offset + 1])?;
    if !rest.is_empty() {
        return Err(TlvError::InvalidTag);
    }
    let header_len = offset + length_bytes;
    if output.len() < header_len {
        return Err(TlvError::BufferTooSmall);
    }
    output[..header_len].copy_from_slice(&header[..header_len]);
    Ok(header_len)
}
