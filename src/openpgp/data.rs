

use super::RSA2048_ATTRIBUTES;
use crate::frontend::tlv;

pub const HISTORICAL: &[u8] = &[0, 0x31, 0x80, 0x73, 0, 0, 0x80, 5, 0x90, 0];
pub const CAPABILITIES: &[u8] = &[0x10, 0, 0, 0, 0, 0, 0, 127, 0, 0];

pub trait DataBackend {
    fn aid(&self) -> &[u8; 16];
    fn pw_status(&mut self) -> Result<[u8; 7], u16>;
    fn algorithm_attributes_changeable(&self) -> bool {
        false
    }

    fn algorithm_attributes(&mut self, _tag: u16, output: &mut [u8]) -> Result<usize, u16> {
        copy(&RSA2048_ATTRIBUTES, output)
    }

    fn set_algorithm_attributes(&mut self, _tag: u16, data: &[u8]) -> Result<(), u16> {
        if data == RSA2048_ATTRIBUTES {
            Ok(())
        } else {
            Err(0x6a80)
        }
    }
    fn read_public(
        &mut self,
        tag: u16,
        output: &mut [u8],
        default_length: usize,
    ) -> Result<usize, u16>;
    fn write_public(&mut self, tag: u16, data: &[u8]) -> Result<(), u16>;
}

fn copy(bytes: &[u8], output: &mut [u8]) -> Result<usize, u16> {
    output
        .get_mut(..bytes.len())
        .ok_or(0x6700u16)?
        .copy_from_slice(bytes);
    Ok(bytes.len())
}
fn append(output: &mut [u8], offset: &mut usize, tag: u32, bytes: &[u8]) -> Result<(), u16> {
    *offset += tlv::write(tag, bytes, output.get_mut(*offset..).ok_or(0x6700u16)?)
        .map_err(|_| 0x6700u16)?;
    Ok(())
}
fn public<B: DataBackend>(
    backend: &mut B,
    tag: u16,
    output: &mut [u8],
    default: usize,
) -> Result<usize, u16> {
    let length = backend.read_public(tag, output, default)?;
    if length > output.len() {
        return Err(0x6581);
    }
    Ok(length)
}

pub fn read<B: DataBackend>(backend: &mut B, tag: u16, output: &mut [u8]) -> Result<usize, u16> {
    match tag {
        0x4f => copy(backend.aid(), output),
        0x5f52 => copy(HISTORICAL, output),
        0xc1..=0xc3 => {
            let length = backend.algorithm_attributes(tag, output)?;
            if length > output.len() {
                return Err(0x6581);
            }
            Ok(length)
        }
        0xc4 => copy(&backend.pw_status()?, output),
        0x6e => {
            let mut offset = 0;
            append(output, &mut offset, 0x4f, backend.aid())?;
            append(output, &mut offset, 0x5f52, HISTORICAL)?;
            let mut inner = [0; 400];
            let mut size = 0;
            let mut capabilities = [0; 10];
            capabilities.copy_from_slice(CAPABILITIES);
            if backend.algorithm_attributes_changeable() {
                capabilities[0] |= 0x04;
            }
            append(&mut inner, &mut size, 0xc0, &capabilities)?;
            let mut buffer = [0; 128];
            for tag in [0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xcd] {
                let n = read(backend, tag, &mut buffer)?;
                append(&mut inner, &mut size, tag as u32, &buffer[..n])?;
            }
            append(output, &mut offset, 0x73, &inner[..size])?;
            Ok(offset)
        }
        0xc5 | 0xc6 | 0xcd => {
            let (first, size) = match tag {
                0xc5 => (0xc7, 20),
                0xc6 => (0xca, 20),
                _ => (0xce, 4),
            };
            if output.len() < size * 3 {
                return Err(0x6700);
            }
            for i in 0..3 {
                if public(
                    backend,
                    first + i as u16,
                    &mut output[i * size..(i + 1) * size],
                    size,
                )? != size
                {
                    return Err(0x6581);
                }
            }
            Ok(size * 3)
        }
        0x7a => {
            let mut count = [0; 3];
            if public(backend, 0x93, &mut count, 3)? != 3 {
                return Err(0x6581);
            }
            tlv::write(0x93, &count, output).map_err(|_| 0x6700u16)
        }
        0x65 => {
            let mut offset = 0;
            let mut buffer = [0; 127];
            for (tag, max) in [(0x5b, 39), (0x5f2d, 8), (0x5f35, 1)] {
                let n = public(backend, tag, &mut buffer, 0)?;
                if n > max {
                    return Err(0x6581);
                }
                append(output, &mut offset, tag as u32, &buffer[..n])?;
            }
            Ok(offset)
        }
        0x5b | 0x5e | 0x5f2d | 0x5f35 | 0x5f50 => {
            let maximum = match tag {
                0x5b => 39,
                0x5f2d => 8,
                0x5f35 => 1,
                _ => 127,
            };
            let length = public(backend, tag, output, 0)?;
            if length > maximum {
                return Err(0x6581);
            }
            Ok(length)
        }
        _ => Err(0x6a88),
    }
}

pub fn write<B: DataBackend>(backend: &mut B, tag: u16, data: &[u8]) -> Result<(), u16> {
    let valid = match tag {
        0x5b => data.len() <= 39,
        0x5e | 0x5f50 => data.len() <= 127,
        0x5f2d => data.len() <= 8 && data.len() % 2 == 0,
        0x5f35 => data.len() == 1 && matches!(data[0], b'1' | b'2' | b'9'),
        0xc7..=0xcc => data.len() == 20,
        0xce..=0xd0 => data.len() == 4,
        0xc1..=0xc3 => return backend.set_algorithm_attributes(tag, data),
        0xc4 => data.len() == 1 && data[0] <= 1,
        _ => return Err(0x6a88),
    };
    if !valid {
        return Err(0x6a80);
    }
    backend.write_public(tag, data)
}

pub fn rsa_public(modulus: &[u8; 256], output: &mut [u8]) -> Result<usize, u16> {
    let mut inner = [0; 266];
    let mut offset = 0;
    append(&mut inner, &mut offset, 0x81, modulus)?;
    append(&mut inner, &mut offset, 0x82, &[1, 0, 1])?;
    tlv::write(0x7f49, &inner[..offset], output).map_err(|_| 0x6700u16)
}


pub fn ec_public(point: &[u8], output: &mut [u8]) -> Result<usize, u16> {
    let mut inner = [0u8; 140];
    let length = tlv::write(0x86, point, &mut inner).map_err(|_| 0x6700u16)?;
    tlv::write(0x7f49, &inner[..length], output).map_err(|_| 0x6700u16)
}


pub fn ecdh_public_input(input: &[u8]) -> Result<&[u8], u16> {
    fn only(input: &[u8], expected: u32) -> Result<&[u8], u16> {
        let (field, rest) = tlv::take(input).map_err(|_| 0x6a80u16)?;
        if field.tag != expected || !rest.is_empty() {
            return Err(0x6a80);
        }
        Ok(field.value)
    }
    only(only(only(input, 0xa6)?, 0x7f49)?, 0x86)
}
