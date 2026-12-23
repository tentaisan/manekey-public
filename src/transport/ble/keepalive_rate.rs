
use super::{BleFidoError, BleFidoFragmentSink, command};



#[derive(Default)]
pub struct BleKeepaliveRate {
    last: Option<(u64, u8)>,
}

impl BleKeepaliveRate {
    pub const INTERVAL_MS: u64 = 100;

    pub const fn new() -> Self {
        Self { last: None }
    }

    pub fn reset(&mut self) {
        self.last = None;
    }




    pub fn forward<E>(
        &mut self,
        now_ms: u64,
        fragment: &[u8],
        send: impl FnOnce(&[u8]) -> Result<bool, E>,
    ) -> Result<bool, E> {
        let status = match fragment {
            [command::KEEPALIVE, 0, 1, status] => Some(*status),
            _ => None,
        };
        if let Some(status) = status {
            if self.last.is_some_and(|(last, previous)| {
                previous == status
                    && now_ms
                        .checked_sub(last)
                        .is_some_and(|elapsed| elapsed < Self::INTERVAL_MS)
            }) {
                return Ok(true);
            }
        }
        if !send(fragment)? {
            return Ok(false);
        }
        if let Some(status) = status {
            self.last = Some((now_ms, status));
        } else {
            self.reset();
        }
        Ok(true)
    }

    pub fn sink<'a, S: BleFidoFragmentSink>(
        &'a mut self,
        inner: &'a mut S,
        now_ms: u64,
    ) -> impl BleFidoFragmentSink + 'a {
        Sink {
            rate: self,
            inner,
            now_ms,
        }
    }
}

struct Sink<'a, S> {
    rate: &'a mut BleKeepaliveRate,
    inner: &'a mut S,
    now_ms: u64,
}

impl<S: BleFidoFragmentSink> BleFidoFragmentSink for Sink<'_, S> {
    fn push_fragment(&mut self, fragment: &[u8]) -> Result<(), BleFidoError> {
        self.rate.forward(self.now_ms, fragment, |bytes| {
            self.inner.push_fragment(bytes).map(|()| true)
        })?;
        Ok(())
    }
}
