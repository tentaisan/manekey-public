
fn write_uint(buf: &mut [u8], value: u64) -> Option<usize> {
    if buf.is_empty() {
        return None;
    }

    if value < 24 {
        buf[0] = value as u8;
        Some(1)
    } else if value <= 0xff {
        if buf.len() < 2 {
            return None;
        }
        buf[0] = 0x18;
        buf[1] = value as u8;
        Some(2)
    } else if value <= 0xffff {
        if buf.len() < 3 {
            return None;
        }
        buf[0] = 0x19;
        buf[1] = ((value >> 8) & 0xff) as u8;
        buf[2] = (value & 0xff) as u8;
        Some(3)
    } else if value <= 0xffffffff {
        if buf.len() < 5 {
            return None;
        }
        buf[0] = 0x1a;
        buf[1] = ((value >> 24) & 0xff) as u8;
        buf[2] = ((value >> 16) & 0xff) as u8;
        buf[3] = ((value >> 8) & 0xff) as u8;
        buf[4] = (value & 0xff) as u8;
        Some(5)
    } else {
        if buf.len() < 9 {
            return None;
        }
        buf[0] = 0x1b;
        buf[1] = ((value >> 56) & 0xff) as u8;
        buf[2] = ((value >> 48) & 0xff) as u8;
        buf[3] = ((value >> 40) & 0xff) as u8;
        buf[4] = ((value >> 32) & 0xff) as u8;
        buf[5] = ((value >> 24) & 0xff) as u8;
        buf[6] = ((value >> 16) & 0xff) as u8;
        buf[7] = ((value >> 8) & 0xff) as u8;
        buf[8] = (value & 0xff) as u8;
        Some(9)
    }
}


fn write_map_len(buf: &mut [u8], len: u8) -> Option<usize> {
    if buf.is_empty() {
        return None;
    }

    if len < 24 {
        buf[0] = 0xa0 | len;
        Some(1)
    } else {
        None
    }
}


fn write_array_len(buf: &mut [u8], len: u8) -> Option<usize> {
    if buf.is_empty() {
        return None;
    }

    if len < 24 {
        buf[0] = 0x80 | len;
        Some(1)
    } else {
        None
    }
}


fn write_string(buf: &mut [u8], major: u8, value: &[u8]) -> Option<usize> {
    let len = value.len();

    let len32 = u32::try_from(len).ok()?;
    let header_len = if len32 < 24 {
        1
    } else if len32 <= 0xff {
        2
    } else if len32 <= 0xffff {
        3
    } else {
        5
    };
    let end = len.checked_add(header_len)?;
    let buf = buf.get_mut(..end)?;
    let written = write_uint(buf, u64::from(len32))?;
    buf[0] |= major;
    buf[written..].copy_from_slice(value);
    Some(end)
}


fn write_bool(buf: &mut [u8], value: bool) -> Option<usize> {
    if buf.is_empty() {
        return None;
    }

    buf[0] = if value { 0xf5 } else { 0xf4 };
    Some(1)
}


fn write_negint(buf: &mut [u8], value: i64) -> Option<usize> {
    if value >= 0 {
        return None;
    }
    let len = write_uint(buf, (-1 - value) as u64)?;
    buf[0] |= 0x20;
    Some(len)
}




/// Bounded CBOR writer; errors do not roll back prior fields.
/// Map and array headers support fewer than 24 elements.
pub struct Writer<'a> {
    buf: &'a mut [u8],
    offset: usize,
}

struct ByteString {
    start: usize,
    payload: usize,
    end: usize,
}

#[inline(never)]
fn reserve_byte_string(available: usize, start: usize, max_len: usize) -> Option<ByteString> {
    let mut capacity = max_len.min(available);
    let mut header = [0; 9];
    let header_len = loop {
        let n = write_uint(&mut header, capacity as u64)?;
        if n <= available && capacity <= available - n {
            break n;
        }
        capacity = capacity.checked_sub(1)?;
    };
    let payload = start + header_len;
    Some(ByteString {
        start,
        payload,
        end: payload + capacity,
    })
}

#[inline(never)]
fn finish_byte_string(
    buf: &mut [u8],
    reservation: ByteString,
    len: Option<usize>,
) -> Option<usize> {
    let ByteString {
        start,
        payload,
        end,
    } = reservation;
    let Some(len) = len.filter(|len| *len <= end - payload) else {
        buf[start..end].fill(0);
        return None;
    };
    let mut header = [0; 9];
    let n = write_uint(&mut header, len as u64)?;
    header[0] |= 0x40;
    buf.copy_within(payload..payload + len, start + n);
    buf[start..start + n].copy_from_slice(&header[..n]);
    let offset = start + n + len;
    buf[offset..end].fill(0);
    Some(offset)
}

impl<'a> Writer<'a> {

    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, offset: 0 }
    }




    pub fn write_raw_u8(&mut self, value: u8) -> Option<()> {
        if self.offset >= self.buf.len() {
            return None;
        }

        self.buf[self.offset] = value;
        self.offset += 1;
        Some(())
    }




    pub fn write_raw_bytes(&mut self, value: &[u8]) -> Option<()> {
        if self.buf.len() < self.offset + value.len() {
            return None;
        }

        self.buf[self.offset..self.offset + value.len()].copy_from_slice(value);
        self.offset += value.len();
        Some(())
    }


    pub fn write_uint(&mut self, value: u64) -> Option<()> {
        let n = write_uint(&mut self.buf[self.offset..], value)?;
        self.offset += n;
        Some(())
    }


    pub fn write_negint(&mut self, value: impl Into<i64>) -> Option<()> {
        let n = write_negint(&mut self.buf[self.offset..], value.into())?;
        self.offset += n;
        Some(())
    }


    pub fn write_map_len(&mut self, len: u8) -> Option<()> {
        let n = write_map_len(&mut self.buf[self.offset..], len)?;
        self.offset += n;
        Some(())
    }


    pub fn write_array_len(&mut self, len: u8) -> Option<()> {
        let n = write_array_len(&mut self.buf[self.offset..], len)?;
        self.offset += n;
        Some(())
    }


    pub fn write_text(&mut self, value: &[u8]) -> Option<()> {
        let n = write_string(&mut self.buf[self.offset..], 0x60, value)?;
        self.offset += n;
        Some(())
    }


    pub fn write_bytes(&mut self, value: &[u8]) -> Option<()> {
        let n = write_string(&mut self.buf[self.offset..], 0x40, value)?;
        self.offset += n;
        Some(())
    }



    pub fn write_bytes_generated(
        &mut self,
        max_len: usize,
        generate: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) -> Option<()> {
        let reservation = reserve_byte_string(self.buf.len() - self.offset, self.offset, max_len)?;
        let len = generate(&mut self.buf[reservation.payload..reservation.end]);
        self.offset = finish_byte_string(self.buf, reservation, len)?;
        Some(())
    }



    pub fn write_bytes_generated_with_prefix(
        &mut self,
        max_len: usize,
        generate: impl FnOnce(&[u8], &mut [u8]) -> Option<usize>,
    ) -> Option<()> {
        let (prefix, remaining) = self.buf.split_at_mut(self.offset);
        let mut writer = Writer::new(remaining);
        writer.write_bytes_generated(max_len, |out| generate(prefix, out))?;
        self.offset += writer.offset;
        Some(())
    }

    pub fn written_len(&self) -> usize {
        self.offset
    }


    pub fn write_bool(&mut self, value: bool) -> Option<()> {
        let n = write_bool(&mut self.buf[self.offset..], value)?;
        self.offset += n;
        Some(())
    }


    pub fn finish(self) -> &'a [u8] {
        &self.buf[..self.offset]
    }
}
