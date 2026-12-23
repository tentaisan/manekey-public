

#[cfg(not(any(feature = "dual-core", feature = "trustzone")))]
mod sdk {
    unsafe extern "C" {
        pub fn manekey_usb_start() -> u32;
        pub fn manekey_usb_generation() -> u32;
        pub fn manekey_usb_bulk_size() -> u32;
        pub fn manekey_usb_take_abort(generation: u32) -> u32;
        pub fn manekey_usb_read(ep: u8, generation: u32, out: *mut u8, capacity: u32) -> i32;
        pub fn manekey_usb_write(ep: u8, generation: u32, data: *const u8, length: u32) -> u32;
    }

    pub fn read(ep: u8, generation: u32, data: &mut [u8]) -> Option<usize> {
        let n = unsafe { manekey_usb_read(ep, generation, data.as_mut_ptr(), data.len() as u32) };
        usize::try_from(n).ok().filter(|&n| n <= data.len())
    }

    pub fn write(ep: u8, generation: u32, data: &[u8]) -> bool {
        unsafe { manekey_usb_write(ep, generation, data.as_ptr(), data.len() as u32) != 0 }
    }
}

#[cfg(not(any(
    feature = "task",
    feature = "dual-core",
    feature = "trustzone",
    feature = "usb-worker-image"
)))]
pub use direct::*;
#[cfg(any(feature = "task", feature = "dual-core", feature = "trustzone"))]
pub use mailbox::*;

#[cfg(not(any(
    feature = "task",
    feature = "dual-core",
    feature = "trustzone",
    feature = "usb-worker-image"
)))]
mod direct {
    use super::sdk;

    pub use sdk::{read, write};

    pub fn start() -> bool {
        unsafe { sdk::manekey_usb_start() != 0 }
    }

    pub fn generation() -> u32 {
        unsafe { sdk::manekey_usb_generation() }
    }

    pub fn bulk_size() -> usize {
        unsafe { sdk::manekey_usb_bulk_size() as usize }
    }

    pub fn take_abort(generation: u32) -> u32 {
        unsafe { sdk::manekey_usb_take_abort(generation) }
    }

    #[inline(always)]
    pub fn idle() {}
}

#[cfg(any(
    feature = "task",
    feature = "dual-core",
    feature = "trustzone",
    feature = "usb-worker-image"
))]
mod mailbox {
    #[cfg(not(any(feature = "dual-core", feature = "trustzone")))]
    use super::sdk;
    #[cfg(any(feature = "dual-core", feature = "trustzone"))]
    use manekey::boundary::mailbox::CompactMailboxEndpoint;
    #[cfg(not(any(feature = "dual-core", feature = "trustzone")))]
    use manekey::boundary::mailbox::{CompactMailboxEndpoint, WorkerMailbox, WorkerSession};
    #[cfg(not(any(feature = "dual-core", feature = "trustzone")))]
    use zeroize::Zeroize;
    use zeroize::Zeroizing;

    const MAX_PACKET: usize = 512;
    const REQUEST_MAX: usize = 4 + MAX_PACKET;
    const START: u32 = 0;
    const GENERATION: u32 = 1;
    const BULK_SIZE: u32 = 2;
    const TAKE_ABORT: u32 = 3;
    const HID_READ: u32 = 4;
    const CCID_READ: u32 = 5;
    const HID_WRITE: u32 = 6;
    const CCID_WRITE: u32 = 7;
    #[cfg(not(any(feature = "dual-core", feature = "trustzone")))]
    const FAILURE: u32 = u32::MAX;

    type PacketMailbox = CompactMailboxEndpoint<REQUEST_MAX, MAX_PACKET, REQUEST_MAX>;

    #[cfg(feature = "task")]
    static MAILBOX: PacketMailbox = PacketMailbox::new();

    fn mailbox() -> &'static PacketMailbox {
        #[cfg(feature = "task")]
        return &MAILBOX;
        #[cfg(not(feature = "task"))]
        {
            // The owner initializes this reserved SRAM before starting the worker.
            unsafe { &*(0x2004_c000 as *const PacketMailbox) }
        }
    }

    #[cfg(any(feature = "dual-core", feature = "trustzone"))]
    #[unsafe(no_mangle)]
    extern "C" fn manekey_usb_worker_initialize() {
        // Called before the worker starts and either side borrows the mailbox.
        assert!(core::mem::size_of::<PacketMailbox>() <= 1024);
        unsafe { (0x2004_c000 as *mut PacketMailbox).write(PacketMailbox::new()) };
    }

    unsafe extern "C" {
        #[cfg(not(feature = "usb-worker-image"))]
        fn manekey_usb_worker_request() -> bool;
        #[cfg(not(feature = "usb-worker-image"))]
        fn manekey_usb_worker_idle();
        fn manekey_usb_worker_fail() -> !;
    }

    fn fail() -> ! {
        unsafe { manekey_usb_worker_fail() }
    }

    #[cfg(not(feature = "usb-worker-image"))]
    fn exchange(operation: u32, request: &[u8], output: &mut [u8]) -> (u32, usize) {
        if mailbox().submit_operation(operation, request).is_err()
            || !unsafe { manekey_usb_worker_request() }
        {
            fail();
        }
        mailbox()
            .take_status_response(output)
            .unwrap_or_else(|_| fail())
    }

    #[cfg(not(feature = "usb-worker-image"))]
    pub fn start() -> bool {
        exchange(START, &[], &mut []).0 == 1
    }

    #[cfg(not(feature = "usb-worker-image"))]
    pub fn generation() -> u32 {
        exchange(GENERATION, &[], &mut []).0
    }

    #[cfg(not(feature = "usb-worker-image"))]
    pub fn bulk_size() -> usize {
        match exchange(BULK_SIZE, &[], &mut []).0 {
            size @ (64 | 512) => size as usize,
            _ => fail(),
        }
    }

    #[cfg(not(feature = "usb-worker-image"))]
    pub fn take_abort(generation: u32) -> u32 {
        let abort = exchange(TAKE_ABORT, &generation.to_le_bytes(), &mut []).0;
        if abort == 0 || (abort & 0xffff_00ff == 0x1_0000) {
            abort
        } else {
            fail()
        }
    }

    #[cfg(not(feature = "usb-worker-image"))]
    pub fn read(ep: u8, generation: u32, data: &mut [u8]) -> Option<usize> {
        let operation = match (ep, data.len()) {
            (1, 64) => HID_READ,
            (2, MAX_PACKET) => CCID_READ,
            _ => fail(),
        };
        let (status, size) = exchange(operation, &generation.to_le_bytes(), data);
        (status == 0).then_some(size)
    }

    #[cfg(not(feature = "usb-worker-image"))]
    pub fn write(ep: u8, generation: u32, data: &[u8]) -> bool {
        let operation = match (ep, data.len()) {
            (0x81, 64) => HID_WRITE,
            (0x82, 0..=MAX_PACKET) => CCID_WRITE,
            _ => fail(),
        };
        let mut request = Zeroizing::new([0; REQUEST_MAX]);
        request[..4].copy_from_slice(&generation.to_le_bytes());
        request[4..][..data.len()].copy_from_slice(data);
        exchange(operation, &request[..4 + data.len()], &mut []).0 == 1
    }

    #[cfg(not(feature = "usb-worker-image"))]
    pub fn idle() {
        unsafe { manekey_usb_worker_idle() };
    }

    #[cfg(not(any(feature = "dual-core", feature = "trustzone")))]
    fn dispatch(operation: u32, input: &[u8], output: &mut [u8; MAX_PACKET]) -> (u32, usize) {
        if input.is_empty() {
            let status = match operation {
                START => unsafe { sdk::manekey_usb_start() },
                GENERATION => unsafe { sdk::manekey_usb_generation() },
                BULK_SIZE => unsafe { sdk::manekey_usb_bulk_size() },
                _ => fail(),
            };
            return (status, 0);
        }
        let (generation, payload) = input.split_first_chunk::<4>().unwrap_or_else(|| fail());
        let generation = u32::from_le_bytes(*generation);
        match (operation, payload.len()) {
            (TAKE_ABORT, 0) => (unsafe { sdk::manekey_usb_take_abort(generation) }, 0),
            (HID_READ | CCID_READ, 0) => {
                let (ep, capacity) = if operation == HID_READ {
                    (1, 64)
                } else {
                    (2, MAX_PACKET)
                };
                sdk::read(ep, generation, &mut output[..capacity])
                    .map_or((FAILURE, 0), |len| (0, len))
            }
            (HID_WRITE, 64) => (sdk::write(0x81, generation, payload) as u32, 0),
            (CCID_WRITE, 0..=MAX_PACKET) => (sdk::write(0x82, generation, payload) as u32, 0),
            _ => fail(),
        }
    }

    #[unsafe(no_mangle)]
    #[cfg(not(any(feature = "dual-core", feature = "trustzone")))]
    extern "C" fn manekey_usb_worker_turn() {
        let mut input = Zeroizing::new([0u8; REQUEST_MAX]);
        let mut output = Zeroizing::new([0u8; MAX_PACKET]);
        let (session, len) = mailbox().begin(&mut input[..]).unwrap_or_else(|_| fail());
        let (status, produced) = dispatch(session.operation(), &input[..len], &mut output);
        input[..len].zeroize();
        if session
            .publish_status_response(status, &output[..produced])
            .is_err()
        {
            fail();
        }
    }
}

#[cfg(feature = "usb-worker-image")]
mod worker_runtime {
    use core::{
        alloc::{GlobalAlloc, Layout},
        panic::PanicInfo,
    };

    struct NoHeap;
    unsafe impl GlobalAlloc for NoHeap {
        unsafe fn alloc(&self, _: Layout) -> *mut u8 {
            core::ptr::null_mut()
        }
        unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
    }
    #[global_allocator]
    static ALLOCATOR: NoHeap = NoHeap;

    #[panic_handler]
    fn panic(_: &PanicInfo<'_>) -> ! {
        unsafe extern "C" {
            fn manekey_usb_worker_fail() -> !;
        }
        unsafe { manekey_usb_worker_fail() }
    }
}
