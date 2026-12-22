
use manekey::transport::ble::{BleFidoError, BleFidoFragmentSink, command};

const INTERVAL_US: u32 = 100_000;

#[derive(Default)]
pub struct KeepaliveRate {
    last: Option<u32>,
}

impl KeepaliveRate {
    pub fn reset(&mut self) {
        self.last = None;
    }

    pub fn sink<'a, S: BleFidoFragmentSink>(
        &'a mut self,
        inner: &'a mut S,
        now: u32,
    ) -> Sink<'a, S> {
        Sink {
            rate: self,
            inner,
            now,
        }
    }
}

pub struct Sink<'a, S> {
    rate: &'a mut KeepaliveRate,
    inner: &'a mut S,
    now: u32,
}

impl<S: BleFidoFragmentSink> BleFidoFragmentSink for Sink<'_, S> {
    fn push_fragment(&mut self, fragment: &[u8]) -> Result<(), BleFidoError> {
        let keepalive = fragment.len() == 4
            && fragment[0] == command::KEEPALIVE
            && fragment[1] == 0
            && fragment[2] == 1;
        if keepalive
            && self
                .rate
                .last
                .is_some_and(|last| self.now.wrapping_sub(last) < INTERVAL_US)
        {
            return Ok(());
        }
        self.inner.push_fragment(fragment)?;
        if keepalive {
            self.rate.last = Some(self.now);
        }
        Ok(())
    }
}
