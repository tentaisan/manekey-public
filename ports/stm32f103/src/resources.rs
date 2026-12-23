
use core::{
    alloc::{GlobalAlloc, Layout},
    ptr::{addr_of, read_volatile},
    sync::atomic::{AtomicU32, Ordering::Relaxed},
};
use stm32f1xx_hal::{
    pac::USART1,
    serial::{Rx, Tx},
};

pub struct Heap(embedded_alloc::LlffHeap);

static HEAP_HIGH: AtomicU32 = AtomicU32::new(0);
static FAILED_SIZE: AtomicU32 = AtomicU32::new(0);

impl Heap {
    pub const fn empty() -> Self {
        Self(embedded_alloc::LlffHeap::empty())
    }


    pub unsafe fn init(&self, start: usize, size: usize) {
        unsafe { self.0.init(start, size) };
    }
}



unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { self.0.alloc(layout) };
        if pointer.is_null() {
            FAILED_SIZE.fetch_max(layout.size() as u32, Relaxed);
        } else {
            HEAP_HIGH.fetch_max(self.0.used() as u32, Relaxed);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { self.0.dealloc(pointer, layout) };
    }
}

pub struct Reporter {
    tx: Tx<USART1>,
    rx: Rx<USART1>,
    stack_used: usize,
    frame: [u8; 20],
    sent: usize,
    #[cfg(any(feature = "task", feature = "mpu"))]
    frame_len: usize,
    #[cfg(feature = "mpu")]
    psp: Option<core::ops::Range<u32>>,
}

impl Reporter {
    pub fn new(tx: Tx<USART1>, rx: Rx<USART1>) -> Self {
        Self {
            tx,
            rx,
            stack_used: 0,
            frame: [0; 20],
            sent: 20,
            #[cfg(any(feature = "task", feature = "mpu"))]
            frame_len: 20,
            #[cfg(feature = "mpu")]
            psp: None,
        }
    }






    #[cfg(feature = "mpu")]
    pub unsafe fn with_psp(mut self, psp: core::ops::Range<u32>) -> Self {
        self.psp = Some(psp);
        self
    }

    pub fn poll(&mut self) {
        #[cfg(not(any(feature = "task", feature = "mpu")))]
        let frame_len = self.frame.len();
        #[cfg(any(feature = "task", feature = "mpu"))]
        let frame_len = self.frame_len;
        if self.sent == frame_len {
            match self.rx.read() {
                Ok(b'?') => self.snapshot(),
                #[cfg(any(feature = "task", feature = "mpu"))]
                Ok(b'M') => {


                    let mpu_type = unsafe { read_volatile(0xe000_ed90 as *const u32) };
                    self.frame[..3].copy_from_slice(b"MPU");
                    self.frame[3] = ((mpu_type >> 8) & 0xff) as u8;
                    self.frame_len = 4;
                    self.sent = 0;
                }
                #[cfg(feature = "mpu")]
                Ok(b'U') => {
                    let Some(psp) = self.psp.clone() else {
                        return;
                    };
                    let first = psp
                        .clone()
                        .step_by(4)
                        .find(|&address| unsafe {
                            read_volatile(address as *const u32) != cortex_m_rt::STACK_PAINT_VALUE
                        })
                        .unwrap_or(psp.end);
                    self.frame[..4].copy_from_slice(b"PSP:");
                    self.frame[4..8].copy_from_slice(&(psp.end - first).to_le_bytes());
                    self.frame[8..12].copy_from_slice(&(psp.end - psp.start).to_le_bytes());
                    self.frame_len = 12;
                    self.sent = 0;
                }
                _ => {}
            }
        } else if self.tx.write_u8(self.frame[self.sent]).is_ok() {
            self.sent += 1;
        }
    }

    fn snapshot(&mut self) {
        unsafe extern "C" {
            static _stack_end: u32;
            static _stack_start: u32;
        }
        let end = addr_of!(_stack_end) as usize;
        let start = addr_of!(_stack_start) as usize;
        let low = start - self.stack_used;


        let first = (end..low)
            .step_by(4)
            .find(|&address| unsafe {
                read_volatile(address as *const u32) != cortex_m_rt::STACK_PAINT_VALUE
            })
            .unwrap_or(low);
        self.stack_used = start - first;
        self.frame[..4].copy_from_slice(b"F103");
        for (field, value) in self.frame[4..].chunks_exact_mut(4).zip([
            self.stack_used as u32,
            (start - end) as u32,
            HEAP_HIGH.load(Relaxed),
            FAILED_SIZE.load(Relaxed),
        ]) {
            field.copy_from_slice(&value.to_le_bytes());
        }
        self.sent = 0;
        #[cfg(any(feature = "task", feature = "mpu"))]
        {
            self.frame_len = self.frame.len();
        }
    }
}
