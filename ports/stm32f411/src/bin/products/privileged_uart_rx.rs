
pub struct RxQueue<const N: usize> {
    bytes: [u8; N],
    read: usize,
    len: usize,
    lost: bool,
}

pub enum RxEvent {
    Byte(u8),
    Lost,
    Empty,
}

impl<const N: usize> RxQueue<N> {
    pub const fn new() -> Self {
        Self {
            bytes: [0; N],
            read: 0,
            len: 0,
            lost: false,
        }
    }

    pub fn lose(&mut self) {
        self.lost = true;
    }

    pub fn pending(&self) -> bool {
        self.lost || self.len != 0
    }

    pub fn push(&mut self, byte: u8) {
        if self.lost {
            return;
        }
        if self.len == N {
            self.lose();
            return;
        }
        self.bytes[(self.read + self.len) % N] = byte;
        self.len += 1;
    }

    pub fn pop(&mut self) -> RxEvent {
        if self.lost {
            self.bytes.fill(0);
            self.read = 0;
            self.len = 0;
            self.lost = false;
            return RxEvent::Lost;
        }
        if self.len == 0 {
            return RxEvent::Empty;
        }
        let byte = self.bytes[self.read];
        self.bytes[self.read] = 0;
        self.read = (self.read + 1) % N;
        self.len -= 1;
        RxEvent::Byte(byte)
    }


    pub fn prefix(&self, out: &mut [u8]) -> usize {
        if self.lost {
            return 0;
        }
        let len = core::cmp::min(self.len, out.len());
        for (index, byte) in out[..len].iter_mut().enumerate() {
            *byte = self.bytes[(self.read + index) % N];
        }
        len
    }
}
