


use crate::transport::{
    interconnect::{InterconnectDecoder, InterconnectFrameError, chunk::FRAME_MAX},
    samd11_bridge::CTAPHID_CHANNEL,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    LegacyCtaphid,
    Chunk,
}

pub struct FrameMux {
    decoder: InterconnectDecoder<FRAME_MAX>,
    quarantined: bool,
}

impl FrameMux {
    pub const fn new() -> Self {
        Self {
            decoder: InterconnectDecoder::new(),
            quarantined: false,
        }
    }


    pub fn init_in_place(destination: &mut core::mem::MaybeUninit<Self>) -> &mut Self {
        let pointer = destination.as_mut_ptr();
        unsafe {
            let decoder = &mut *core::ptr::addr_of_mut!((*pointer).decoder)
                .cast::<core::mem::MaybeUninit<InterconnectDecoder<FRAME_MAX>>>();
            InterconnectDecoder::init_in_place(decoder);
            core::ptr::addr_of_mut!((*pointer).quarantined).write(false);
            destination.assume_init_mut()
        }
    }


    pub fn push(
        &mut self,
        byte: u8,
        output: &mut [u8],
    ) -> Result<Option<(Route, usize)>, InterconnectFrameError> {
        if self.quarantined {
            return Ok(None);
        }
        let Some(frame) = self.decoder.push(byte)? else {
            return Ok(None);
        };
        let route = if frame.channel() == CTAPHID_CHANNEL {
            Route::LegacyCtaphid
        } else {
            Route::Chunk
        };
        Ok(Some((route, frame.encode_into(output)?)))
    }


    pub fn wipe(&mut self) {
        self.decoder.wipe();
    }

    pub const fn is_receiving(&self) -> bool {
        self.decoder.is_receiving()
    }


    pub fn quarantine(&mut self) {
        self.wipe();
        self.quarantined = true;
    }

    pub fn resume_after_idle(&mut self) {
        self.wipe();
        self.quarantined = false;
    }

    pub const fn is_quarantined(&self) -> bool {
        self.quarantined
    }
}

impl Default for FrameMux {
    fn default() -> Self {
        Self::new()
    }
}
