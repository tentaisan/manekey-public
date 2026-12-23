
use manekey::security::{NonsecureVector, NonsecureVectorError};

pub const NS_FLASH_START: u32 = 0x0816_7000;
pub const NS_FLASH_END: u32 = 0x0817_4000;
pub const NS_DMA_START: u32 = 0x2003_0000;
pub const NS_RAM_START: u32 = 0x2003_0480;
pub const NS_RAM_END: u32 = 0x2004_0000;

pub const NS_STACK_START: u32 = 0x2003_4000;



const RELOCATED_NS_STACK_START: u32 = 0x2003_9000;








#[cfg(any(test, target_arch = "arm"))]
fn pris_aircr_write(before: u32) -> u32 {
    const PRESERVED_FIELDS: u32 = (7 << 8) | (1 << 13) | (1 << 3);
    (0x05fa << 16) | (before & PRESERVED_FIELDS) | (1 << 14)
}

#[cfg(any(test, target_arch = "arm"))]
fn pris_aircr_matches(before: u32, after: u32) -> bool {
    const FIELDS: u32 = (7 << 8) | (1 << 13) | (1 << 3);
    after & (1 << 14) != 0 && (before & FIELDS) == (after & FIELDS)
}

#[cfg(any(test, target_arch = "arm"))]
fn pris_secure_irq_priority_allowed(priority: u8) -> bool {
    priority < 0x80
}

#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
unsafe fn configure_pris_candidate() -> bool {
    let aircr = 0xe000_ed0c as *mut u32;
    let before = unsafe { core::ptr::read_volatile(aircr) };
    unsafe { core::ptr::write_volatile(aircr, pris_aircr_write(before)) };
    cortex_m::asm::dsb();
    cortex_m::asm::isb();
    if !pris_aircr_matches(before, unsafe { core::ptr::read_volatile(aircr) }) {
        return false;
    }
    for bank in 0..4 {
        let enabled = unsafe { core::ptr::read_volatile((0xe000_e100usize + bank * 4) as *const u32) };
        for bit in 0..32 {
            if enabled & (1 << bit) != 0 {
                let irq = bank * 32 + bit;
                let priority = unsafe { core::ptr::read_volatile((0xe000_e400usize + irq) as *const u8) };
                if !pris_secure_irq_priority_allowed(priority) { return false; }
            }
        }
    }
    true
}

#[cfg(any(test, target_arch = "arm"))]
fn secure_interrupt_handoff_ready(secure_mask: u32, nonsecure_mask: u32, priorities_valid: bool) -> bool {
    secure_mask & 1 == 1 && nonsecure_mask & 1 == 1 && priorities_valid
}

pub(crate) fn valid_entrypoints(reset: u32, exception: u32) -> bool {
    reset & 1 != 0 && exception & 1 != 0 && reset != exception
        && (NS_FLASH_START..NS_FLASH_END).contains(&(reset & !1))
        && (NS_FLASH_START..NS_FLASH_END).contains(&(exception & !1))
}




pub const fn validate_ns_vector(
    vector: NonsecureVector,
) -> Result<NonsecureVector, NonsecureVectorError> {
    vector.validate_in(NS_STACK_START, NS_RAM_END, NS_FLASH_START, NS_FLASH_END)
}




pub fn validate_ns_core_vectors(
    words: &[u32; 16], expected_reset: u32, expected_exception: u32,
) -> bool {
    let vector = NonsecureVector { main_stack_pointer: words[0], reset_handler: words[1] };
    if validate_ns_vector(vector).is_err()
        || words[1] != expected_reset
        || expected_exception == expected_reset
        || expected_exception & 1 == 0
        || !(NS_FLASH_START..NS_FLASH_END).contains(&(expected_exception & !1))
    {
        return false;
    }
    words[2..].iter().all(|word| *word == expected_exception)
}




pub const RELOCATED_RADIO_ITNS: [u32; 4] = [0xe000_0000, 0x0000_10ff, 0x0000_00d8, 0];




pub const fn relocated_irq_routing_ready(enabled: [u32; 4], pending: [u32; 4]) -> bool {
    let mut bank = 0;
    while bank < 4 {
        if enabled[bank] != 0 || pending[bank] != 0 { return false; }
        bank += 1;
    }
    true
}


pub trait RelocatedIrqRegisters {
    fn enabled(&mut self, bank: usize) -> Option<u32>;
    fn pending(&mut self, bank: usize) -> Option<u32>;
    fn target(&mut self, bank: usize) -> Option<u32>;
    fn write_target(&mut self, bank: usize, value: u32) -> bool;
    fn barrier(&mut self);
}










pub unsafe fn route_relocated_radio_candidate(io: &mut impl RelocatedIrqRegisters) -> bool {
    fn snapshot(io: &mut impl RelocatedIrqRegisters) -> Option<([u32; 4], [u32; 4], [u32; 4])> {
        let mut enabled = [0; 4];
        let mut pending = [0; 4];
        let mut target = [0; 4];
        for bank in 0..4 {
            enabled[bank] = io.enabled(bank)?;
            pending[bank] = io.pending(bank)?;
            target[bank] = io.target(bank)?;
        }
        Some((enabled, pending, target))
    }
    let Some(initial) = snapshot(io) else { return false };
    if !relocated_irq_routing_ready(initial.0, initial.1)
        || initial.2 != [0; 4] || snapshot(io) != Some(initial) { return false; }
    for (bank, value) in RELOCATED_RADIO_ITNS.iter().copied().enumerate() {
        if !io.write_target(bank, value) { return false; }
        io.barrier();
        let Some(current) = snapshot(io) else { return false };
        let mut expected = [0; 4];
        expected[..=bank].copy_from_slice(&RELOCATED_RADIO_ITNS[..=bank]);
        if !relocated_irq_routing_ready(current.0, current.1) || current.2 != expected {
            return false;
        }
    }
    snapshot(io) == Some(([0; 4], [0; 4], RELOCATED_RADIO_ITNS))
}



#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
pub struct RelocatedIrqMmio { _private: () }

#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
impl RelocatedIrqMmio {



    pub unsafe fn new() -> Self { Self { _private: () } }
}

#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
impl RelocatedIrqRegisters for RelocatedIrqMmio {
    fn enabled(&mut self, bank: usize) -> Option<u32> {
        (bank < 4).then(|| unsafe { core::ptr::read_volatile((0xe000_e100usize + bank * 4) as *const u32) })
    }
    fn pending(&mut self, bank: usize) -> Option<u32> {
        (bank < 4).then(|| unsafe { core::ptr::read_volatile((0xe000_e200usize + bank * 4) as *const u32) })
    }
    fn target(&mut self, bank: usize) -> Option<u32> {
        (bank < 4).then(|| unsafe { core::ptr::read_volatile((0xe000_e380usize + bank * 4) as *const u32) })
    }
    fn write_target(&mut self, bank: usize, value: u32) -> bool {
        if bank >= 4 { return false; }
        unsafe { core::ptr::write_volatile((0xe000_e380usize + bank * 4) as *mut u32, value) };
        true
    }
    fn barrier(&mut self) { cortex_m::asm::dsb(); cortex_m::asm::isb(); }
}





pub fn validate_relocated_radio_vectors(
    words: &[u32; 128], expected_reset: u32, expected_exception: u32,
    expected: &[(i32, u32)], stack_min: u32,
) -> bool {
    const START: u32 = 0x0809_a000;
    const END: u32 = 0x0817_4000;
    const REQUIRED: [i32; 17] = [-2, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 44, 67, 68, 70, 71];
    let executable = |value: u32| value & 1 != 0 && (START..END).contains(&(value & !1));
    if !(NS_RAM_START..NS_RAM_END).contains(&stack_min)
        || words[0] & 7 != 0 || words[0] <= stack_min || words[0] > NS_RAM_END
        || words[1] != expected_reset || !executable(expected_reset)
        || !executable(expected_exception) || expected_reset == expected_exception
        || expected.len() != REQUIRED.len() {
        return false;
    }
    let mut allowed = [expected_exception; 128];
    allowed[0] = words[0];
    allowed[1] = expected_reset;
    let mut seen_pendsv = false;
    for (position, &(irq, handler)) in expected.iter().enumerate() {
        if !REQUIRED.contains(&irq) || !executable(handler)
            || handler == expected_exception || handler == expected_reset
            || expected[..position].iter().any(|&(previous, _)| previous == irq)
        { return false; }
        if irq == -2 { seen_pendsv = true; }
        allowed[(irq + 16) as usize] = handler;
    }
    seen_pendsv && words == &allowed
}


















#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
pub unsafe fn handoff_candidate(before: &ProtectionSnapshot, expected_reset: u32, expected_exception: u32) -> ! {
    let mut registers = CandidateMmio;
    let Some(after) = registers.scalars() else {
        loop { core::hint::spin_loop(); }
    };
    let ppu = [CandidateMmio::read(0x4400_8060), CandidateMmio::read(0x4400_8064)];
    let ppu_privileged = [CandidateMmio::read(0x4400_8040), CandidateMmio::read(0x4400_8044)];
    let masters_privileged = CandidateMmio::read(0x4400_8150);
    let mut bus = crate::dma_fence::Mmio;
    if !matches_rail_attribution(before, &after, ppu, &mut bus)
        || !matches_up_privilege_candidate(ppu, ppu_privileged, masters_privileged)
        || registers.scalars() != Some(after)
        || ppu != [CandidateMmio::read(0x4400_8060), CandidateMmio::read(0x4400_8064)]
        || ppu_privileged != [CandidateMmio::read(0x4400_8040), CandidateMmio::read(0x4400_8044)]
        || masters_privileged != CandidateMmio::read(0x4400_8150)
        || crate::dma_fence::check_tz_layout_candidate(&mut bus).is_err() {
        loop { core::hint::spin_loop(); }
    }
    let mut words = [0u32; 16];
    for (index, word) in words.iter_mut().enumerate() {
        *word = unsafe { core::ptr::read_volatile((NS_FLASH_START as *const u32).add(index)) };
    }
    if !validate_ns_core_vectors(&words, expected_reset, expected_exception) {
        loop { core::hint::spin_loop(); }
    }
    let vector = NonsecureVector { main_stack_pointer: words[0], reset_handler: words[1] };
    let Ok(vector) = validate_ns_vector(vector) else {
        loop { core::hint::spin_loop(); }
    };
    unsafe {



        core::arch::asm!("msr PRIMASK_NS, {masked}", "msr CONTROL_NS, {control}",
                         masked = in(reg) 1u32, control = in(reg) 0u32,
                         options(nostack, preserves_flags));
        core::arch::asm!("msr MSPLIM_NS, {limit}", limit = in(reg) NS_STACK_START,
                         options(nostack, preserves_flags));
        cortex_m::register::msp::write_ns(vector.main_stack_pointer);
    }
    cortex_m::asm::dsb();
    cortex_m::asm::isb();
    unsafe extern "C" { fn manekey_mg24_ble_priorities_valid() -> i32; }
    let secure_mask: u32;
    let nonsecure_mask: u32;
    unsafe {
        core::arch::asm!("mrs {s}, PRIMASK", "mrs {n}, PRIMASK_NS",
            s = out(reg) secure_mask, n = out(reg) nonsecure_mask,
            options(nomem, nostack, preserves_flags));
    }
    if !secure_interrupt_handoff_ready(secure_mask, nonsecure_mask,
        unsafe { manekey_mg24_ble_priorities_valid() } == 1) {
        loop { core::hint::spin_loop(); }
    }
    if !unsafe { configure_pris_candidate() } {
        loop { core::hint::spin_loop(); }
    }
    unsafe { cortex_m::interrupt::enable() };
    unsafe { cortex_m::asm::bx_ns(vector.bxns_address()); }
    loop { core::hint::spin_loop(); }
}



#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Region {
    pub rbar: u32,
    pub rlar: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    pub mair0: u32,
    pub control: u32,
    pub regions: [Region; 3],
}






pub const fn relocated_privileged_radio_regions() -> [Region; 8] {
    const fn device(first: u32, last: u32, read_only: bool) -> Region {


        Region { rbar: first | if read_only { 5 } else { 1 }, rlar: (last & !31) | 3 }
    }
    let base = relocated_candidate();
    [
        base.regions[0], base.regions[1], base.regions[2],


        device(0x5000_0000, 0x5003_bfff, false),
        device(0x5003_c4c0, 0x5003_c4ff, false),
        device(0x5003_c540, 0x5003_c59f, false),
        device(0x5004_0000, 0x5fff_ffff, false),
        device(0xb000_0000, 0xbfff_ffff, false),
    ]
}





pub const fn relocated_privileged_radio_modem_alias_regions() -> [Region; 10] {
    let base = relocated_privileged_radio_regions();
    [base[0], base[1], base[2], base[3], base[4], base[5], base[6], base[7],
     Region { rbar: 0x5003_d541, rlar: 0x5003_d563 },
     Region { rbar: 0x5003_e541, rlar: 0x5003_e563 }]
}








pub const fn relocated_privileged_clock_guard_regions() -> [Region; 14] {
    const fn device(first: u32, last: u32) -> Region {
        Region { rbar: first | 1, rlar: (last & !31) | 3 }
    }
    let p = relocated_privileged_radio_modem_alias_regions();
    [
        p[0], p[1], p[2],
        device(0x5000_0000, 0x5000_805f),
        device(0x5000_8180, 0x5000_915f),
        device(0x5000_9180, 0x5000_a05f),
        device(0x5000_a180, 0x5000_b05f),
        device(0x5000_b180, 0x5003_bfff),
        p[4], p[5], p[6], p[7], p[8], p[9],
    ]
}






pub const fn relocated_privileged_clock_read_regions() -> [Region; 15] {
    let p = relocated_privileged_clock_guard_regions();
    [p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9], p[10], p[11], p[12], p[13],
     Region { rbar: 0x5000_8065, rlar: 0x5000_8163 }]
}






pub const fn relocated_privileged_lfrco_guard_regions() -> [Region; 16] {
    let p = relocated_privileged_clock_read_regions();
    [p[0], p[1], p[2], p[3], p[4], p[5], p[6],
     Region { rbar: 0x5000_b181, rlar: 0x5002_3fe3 },
     Region { rbar: 0x5002_8001, rlar: 0x5003_bfe3 },
     p[8], p[9], p[10], p[11], p[12], p[13], p[14]]
}






pub const fn relocated_devinfo_trial_regions() -> [Region; 16] {
    let p = relocated_privileged_lfrco_guard_regions();
    [
        Region { rbar: p[0].rbar, rlar: p[1].rlar },
        p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15],
        Region { rbar: 0x0fe0_8005, rlar: 0x0fe0_83e1 },
    ]
}





pub const fn relocated_devinfo_trial_sau() -> [SauRegion; 8] {
    let mut plan = relocated_sau_candidate();
    plan[4] = SauRegion { first: 0x0fe0_8000, last: 0x0fe0_83ff, nonsecure_callable: false };
    plan
}






pub const fn relocated_lfrco_cfg_read_trial_regions() -> [Region; 16] {
    let mut plan = relocated_devinfo_trial_regions();

    plan[15] = Region { rbar: 0x5002_4025, rlar: 0x5002_4023 };
    plan
}




const fn selected_lfrco_regions() -> [Region; 16] {



    { relocated_privileged_lfrco_guard_regions() }
}








pub const fn relocated_privileged_background_regions() -> [Region; 8] {
    const fn gpio_read_only(first: u32, last: u32) -> Region {
        Region { rbar: first | 5, rlar: (last & !31) | 3 }
    }
    let base = relocated_candidate();
    [
        base.regions[0], base.regions[1], base.regions[2],
        gpio_read_only(0x5003_c000, 0x5003_c4bf),
        gpio_read_only(0x5003_c500, 0x5003_c53f),
        gpio_read_only(0x5003_c5a0, 0x5003_d53f),
        gpio_read_only(0x5003_d580, 0x5003_e53f),
        gpio_read_only(0x5003_e580, 0x5003_ffff),
    ]
}


pub const RELOCATED_PRIVILEGED_BACKGROUND_CONTROL: u32 = 7;



#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtectionSnapshot {
    pub smu_status: u32,
    pub m33ctrl: u32,
    pub vtor_ns: u32,
    pub mpu_mair0: u32,
    pub mpu_control: u32,
    pub mpu_region_count: usize,
    pub mpu_regions: [Region; 16],
    pub sau_control: u32,
    pub sau_regions: [Region; 8],
}

#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
struct Handoff {
    before: ProtectionSnapshot,
    reset: u32,
    exception: u32,
}

#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
static HANDOFF_STATE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
static mut HANDOFF: core::mem::MaybeUninit<Handoff> = core::mem::MaybeUninit::uninit();

#[cfg(all(feature = "composite-tz-burtc-clock-offline", target_arch = "arm", target_os = "none"))]
static RELOCATED_HANDOFF_STATE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
#[cfg(all(feature = "composite-tz-burtc-clock-offline", target_arch = "arm", target_os = "none"))]
static mut RELOCATED_HANDOFF: core::mem::MaybeUninit<Handoff> = core::mem::MaybeUninit::uninit();









#[cfg(all(feature = "composite-tz-burtc-clock-offline", target_arch = "arm", target_os = "none"))]
pub unsafe fn prepare_relocated_handoff_candidate(before: ProtectionSnapshot, reset: u32, exception: u32) -> bool {
    use core::sync::atomic::Ordering;
    if before.m33ctrl & REQUIRED_LOCKS != 0 || !matches_relocated_lfrco_guard_configuration(&before)
        || reset & 1 == 0 || exception & 1 == 0 || reset == exception
        || !(0x0809_a000..0x0817_4000).contains(&(reset & !1))
        || !(0x0809_a000..0x0817_4000).contains(&(exception & !1)) { return false; }
    if RELOCATED_HANDOFF_STATE.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return false;
    }
    unsafe { core::ptr::addr_of_mut!(RELOCATED_HANDOFF).write(core::mem::MaybeUninit::new(Handoff { before, reset, exception })) };
    RELOCATED_HANDOFF_STATE.store(2, Ordering::Release);
    true
}







#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
pub unsafe fn prepare_handoff_candidate(before: ProtectionSnapshot, reset: u32, exception: u32) -> bool {
    use core::sync::atomic::Ordering;
    if before.m33ctrl & REQUIRED_LOCKS != 0 || !matches_configuration(&before)
        || !valid_entrypoints(reset, exception) {
        return false;
    }
    if HANDOFF_STATE.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return false;
    }
    unsafe { core::ptr::addr_of_mut!(HANDOFF).write(core::mem::MaybeUninit::new(Handoff { before, reset, exception })) };
    HANDOFF_STATE.store(2, Ordering::Release);
    true
}


#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn manekey_mg24_tz_start_nonsecure() -> ! {
    #[cfg(feature = "composite-tz-relocated-manifest-offline")]
    unsafe { relocated_handoff_link_only() }
    #[cfg(not(feature = "composite-tz-relocated-manifest-offline"))]
    {
    use core::sync::atomic::Ordering;
    if HANDOFF_STATE.compare_exchange(2, 3, Ordering::Acquire, Ordering::Relaxed).is_err() {
        loop { core::hint::spin_loop(); }
    }
    let handoff = unsafe { (&*core::ptr::addr_of!(HANDOFF)).assume_init_ref() };
    unsafe { handoff_candidate(&handoff.before, handoff.reset, handoff.exception) }
    }
}

#[cfg(all(feature = "composite-tz-relocated-manifest-offline", target_arch = "arm", target_os = "none"))]
mod relocated_manifest {
    include!(env!("MANEKEY_MG24_TZ_NS_VECTOR_MANIFEST"));
}






#[cfg(all(feature = "composite-tz-relocated-manifest-offline", target_arch = "arm", target_os = "none"))]
unsafe fn relocated_handoff_link_only() -> ! {
    use core::sync::atomic::Ordering;
    let _previous = crate::tz_interrupt::mask();
    if !crate::tz_interrupt::active()
        || !unsafe { verify_staged_relocated_candidate(&relocated_manifest::NS_IRQ_HANDLERS) }
        || RELOCATED_HANDOFF_STATE.compare_exchange(2, 3, Ordering::AcqRel, Ordering::Acquire).is_err() {
        loop { core::hint::spin_loop(); }
    }
    let handoff = unsafe { (&*core::ptr::addr_of!(RELOCATED_HANDOFF)).assume_init_ref() };
    if handoff.reset != relocated_manifest::NS_RESET || handoff.exception != relocated_manifest::NS_EXCEPTION {
        loop { core::hint::spin_loop(); }
    }
    let stack = unsafe { core::ptr::read_volatile(0x0809_a000 as *const u32) };
    let vector = NonsecureVector { main_stack_pointer: stack, reset_handler: handoff.reset };
    let Ok(vector) = vector.validate_in(RELOCATED_NS_STACK_START, NS_RAM_END, 0x0809_a000, 0x0817_4000) else {
        loop { core::hint::spin_loop(); }
    };
    unsafe {
        core::arch::asm!("msr PRIMASK_NS, {masked}", "msr CONTROL_NS, {control}",
            masked = in(reg) 1u32, control = in(reg) 0u32, options(nostack, preserves_flags));
        core::arch::asm!("msr MSPLIM_NS, {limit}", limit = in(reg) RELOCATED_NS_STACK_START,
            options(nostack, preserves_flags));
        cortex_m::register::msp::write_ns(vector.main_stack_pointer);
    }
    cortex_m::asm::dsb(); cortex_m::asm::isb();
    let secure_mask: u32;
    let nonsecure_mask: u32;
    unsafe { core::arch::asm!("mrs {s}, PRIMASK", "mrs {n}, PRIMASK_NS",
        s = out(reg) secure_mask, n = out(reg) nonsecure_mask, options(nomem, nostack, preserves_flags)); }





    let secure_priorities_valid = unsafe { configure_pris_candidate() };
    if !secure_interrupt_handoff_ready(secure_mask, nonsecure_mask, secure_priorities_valid) {
        loop { core::hint::spin_loop(); }
    }
    unsafe { cortex_m::interrupt::enable() };
    unsafe { cortex_m::asm::bx_ns(vector.bxns_address()); }
    loop { core::hint::spin_loop(); }
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LockReadback {
    pub smu_status: u32,
    pub m33ctrl: u32,
    pub vtor_ns: u32,
    pub mpu_mair0: u32,
    pub mpu_control: u32,
    pub sau_control: u32,
}

const REQUIRED_LOCKS: u32 = (1 << 1) | (1 << 3) | (1 << 4);







pub const fn matches_up_privilege_candidate(
    peripheral_secure: [u32; 2], peripheral_privileged: [u32; 2], masters_privileged: u32,
) -> bool {
    const UP_CLOCK0: u32 = (1 << 2) | (1 << 7) | (1 << 12) | (1 << 31);
    const UP_CLOCK1: u32 = 1 << 14;
    peripheral_secure[0] & UP_CLOCK0 == 0
        && peripheral_secure[1] & UP_CLOCK1 == 0
        && peripheral_secure[1] & (1 << 4) != 0
        && peripheral_privileged[0] & UP_CLOCK0 == UP_CLOCK0
        && peripheral_privileged[1] & UP_CLOCK1 == UP_CLOCK1
        && masters_privileged == 0
}











pub unsafe fn configure_up_privilege_candidate(io: &mut impl crate::dma_fence::Registers) -> Option<()> {
    const OFFSETS: [u32; 6] = [0x04, 0x60, 0x64, 0x40, 0x44, 0x150];
    const UP0: u32 = (1 << 2) | (1 << 7) | (1 << 12) | (1 << 31);
    const UP1: u32 = 1 << 14;
    fn snapshot(io: &mut impl crate::dma_fence::Registers) -> Option<[u32; 6]> {
        let mut values = [0; 6];
        for (value, offset) in values.iter_mut().zip(OFFSETS) { *value = io.read(offset)?; }
        Some(values)
    }
    let mut expected = snapshot(io)?;
    if expected[0] != 0 || snapshot(io)? != expected { return None; }
    let target = [
        0, expected[1] & !UP0, (expected[2] & !UP1) | (1 << 4),
        expected[3] | UP0, expected[4] | UP1, 0,
    ];

    let steps = [(5, target[5]), (2, expected[2] | (1 << 4)),
                 (3, target[3]), (4, target[4]), (1, target[1]), (2, target[2])];
    for (index, value) in steps {
        if expected[index] == value { continue; }
        io.write(OFFSETS[index], value);
        io.barrier();
        expected[index] = value;
        if snapshot(io)? != expected { return None; }
    }
    if matches_up_privilege_candidate([expected[1], expected[2]], [expected[3], expected[4]], expected[5]) {
        Some(())
    } else { None }
}



pub struct BurtcAttributionCandidate { consumed: bool }
impl BurtcAttributionCandidate {
    pub const fn new() -> Self { Self { consumed: false } }






    pub unsafe fn install(&mut self, io: &mut impl crate::dma_fence::Registers) -> Option<()> {
        if self.consumed { return None; }
        self.consumed = true;
        let status = io.read(0x04)?;
        let before = io.read(0x60)?;
        if status != 0 || io.read(0x04)? != status || io.read(0x60)? != before { return None; }
        let expected = before | (1 << 21);
        if expected != before { io.write(0x60, expected); io.barrier(); }
        if io.read(0x04)? != 0 || io.read(0x60)? != expected { return None; }
        Some(())
    }
}




pub trait ProtectionReader {
    fn scalars(&mut self) -> Option<LockReadback>;
    fn mpu_count(&mut self) -> Option<usize>;
    fn sau_count(&mut self) -> Option<usize>;
    fn mpu_selector(&mut self) -> Option<u32>;
    fn sau_selector(&mut self) -> Option<u32>;
    fn select_mpu(&mut self, index: u32) -> bool;
    fn select_sau(&mut self, index: u32) -> bool;
    fn mpu_region(&mut self) -> Option<Region>;
    fn sau_region(&mut self) -> Option<Region>;
}




pub fn observe_prelock(reader: &mut impl ProtectionReader) -> Option<ProtectionSnapshot> {
    let first = reader.scalars()?;
    if first.smu_status & !1 != 0 || first.m33ctrl & REQUIRED_LOCKS != 0 { return None; }
    let mpu_count = reader.mpu_count()?;
    if !(3..=16).contains(&mpu_count) || reader.sau_count()? != 8 { return None; }
    let original_mpu = reader.mpu_selector()?;
    let original_sau = reader.sau_selector()?;
    let mut mpu_regions = [Region { rbar: 0, rlar: 0 }; 16];
    let mut sau_regions = [Region { rbar: 0, rlar: 0 }; 8];
    let collected = (|| {
        for (index, region) in mpu_regions[..mpu_count].iter_mut().enumerate() {
            if !reader.select_mpu(index as u32) || reader.mpu_selector()? != index as u32 { return None; }
            *region = reader.mpu_region()?;
        }
        for (index, region) in sau_regions.iter_mut().enumerate() {
            if !reader.select_sau(index as u32) || reader.sau_selector()? != index as u32 { return None; }
            *region = reader.sau_region()?;
        }
        Some(())
    })();
    let mpu_restored = reader.select_mpu(original_mpu) && reader.mpu_selector() == Some(original_mpu);
    let sau_restored = reader.select_sau(original_sau) && reader.sau_selector() == Some(original_sau);
    if collected.is_none() || !mpu_restored || !sau_restored || reader.scalars()? != first { return None; }
    Some(ProtectionSnapshot {
        smu_status: first.smu_status, m33ctrl: first.m33ctrl, vtor_ns: first.vtor_ns, mpu_mair0: first.mpu_mair0,
        mpu_control: first.mpu_control, mpu_region_count: mpu_count, mpu_regions,
        sau_control: first.sau_control, sau_regions,
    })
}

#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
struct CandidateMmio;

#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
impl CandidateMmio {
    fn read(address: usize) -> u32 { unsafe { core::ptr::read_volatile(address as *const u32) } }
    fn select(address: usize, value: u32) -> bool {
        unsafe { core::ptr::write_volatile(address as *mut u32, value); }
        cortex_m::asm::dsb();
        cortex_m::asm::isb();
        Self::read(address) == value
    }
}








#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
pub unsafe fn install_cpu_candidate(reset: u32, exception: u32) -> bool {
    const MPU_CTRL: usize = 0xe002_ed94;
    const MPU_RNR: usize = 0xe002_ed98;
    const MPU_RBAR: usize = 0xe002_ed9c;
    const MPU_RLAR: usize = 0xe002_eda0;
    const MPU_MAIR0: usize = 0xe002_edc0;
    const SAU_CTRL: usize = 0xe000_edd0;
    const SAU_RNR: usize = 0xe000_edd8;
    const SAU_RBAR: usize = 0xe000_eddc;
    const SAU_RLAR: usize = 0xe000_ede0;
    const VTOR_NS: usize = 0xe002_ed08;
    const SMU_M33CTRL: usize = 0x4400_8020;

    fn write(address: usize, value: u32) -> bool {
        unsafe { core::ptr::write_volatile(address as *mut u32, value) };
        cortex_m::asm::dsb();
        cortex_m::asm::isb();
        CandidateMmio::read(address) == value
    }

    if !valid_entrypoints(reset, exception) { return false; }
    let mut io = CandidateMmio;
    let Some(initial) = io.scalars() else { return false };
    let Some(count) = io.mpu_count() else { return false };
    if initial.smu_status != 0 || initial.m33ctrl & REQUIRED_LOCKS != 0
        || !(3..=16).contains(&count) || io.sau_count() != Some(8) {
        return false;
    }
    if !write(MPU_CTRL, 0) || !write(SAU_CTRL, 0) { return false; }
    let plan = candidate();
    if !write(MPU_MAIR0, plan.mair0) { return false; }
    for index in 0..count {
        let region = plan.regions.get(index).copied().unwrap_or(Region { rbar: 0, rlar: 0 });
        if !write(MPU_RNR, index as u32) || !write(MPU_RLAR, 0)
            || !write(MPU_RBAR, region.rbar) || !write(MPU_RLAR, region.rlar) { return false; }
    }
    for (index, region) in sau_candidate().iter().enumerate() {
        let rlar = (region.last & !31) | (u32::from(region.nonsecure_callable) << 1) | 1;
        if !write(SAU_RNR, index as u32) || !write(SAU_RLAR, 0)
            || !write(SAU_RBAR, region.first) || !write(SAU_RLAR, rlar) { return false; }
    }
    if !write(VTOR_NS, NS_FLASH_START) || !write(SAU_CTRL, 1) || !write(MPU_CTRL, plan.control) {
        return false;
    }
    let Some(before) = observe_prelock(&mut io) else { return false };
    let locked = write(SMU_M33CTRL, initial.m33ctrl | REQUIRED_LOCKS)
        && io.scalars().is_some_and(|after| matches_locked_transition(&before, &after));
    if !locked {
        HANDOFF_STATE.store(3, core::sync::atomic::Ordering::Release);
        return false;
    }
    unsafe { prepare_handoff_candidate(before, reset, exception) }
}











#[cfg(all(feature = "composite-tz-burtc-clock-offline", target_arch = "arm", target_os = "none"))]
pub unsafe fn install_relocated_lfrco_candidate(reset: u32, exception: u32) -> Option<ProtectionSnapshot> {
    const MPU_CTRL: usize = 0xe002_ed94;
    const MPU_RNR: usize = 0xe002_ed98;
    const MPU_RBAR: usize = 0xe002_ed9c;
    const MPU_RLAR: usize = 0xe002_eda0;
    const MPU_MAIR0: usize = 0xe002_edc0;
    const SAU_CTRL: usize = 0xe000_edd0;
    const SAU_RNR: usize = 0xe000_edd8;
    const SAU_RBAR: usize = 0xe000_eddc;
    const SAU_RLAR: usize = 0xe000_ede0;
    const VTOR_NS: usize = 0xe002_ed08;
    const SMU_M33CTRL: usize = 0x4400_8020;
    fn write(address: usize, value: u32) -> bool {
        unsafe { core::ptr::write_volatile(address as *mut u32, value) };
        cortex_m::asm::dsb(); cortex_m::asm::isb();
        CandidateMmio::read(address) == value
    }
    if reset & 1 == 0 || exception & 1 == 0 || reset == exception
        || !(0x0809_a000..0x0817_4000).contains(&(reset & !1))
        || !(0x0809_a000..0x0817_4000).contains(&(exception & !1)) { return None; }
    let mut io = CandidateMmio;
    let initial = io.scalars()?;
    if initial.smu_status != 0 || initial.m33ctrl & REQUIRED_LOCKS != 0
        || io.mpu_count()? != 16 || io.sau_count()? != 8 { return None; }
    if !write(MPU_CTRL, 0) || !write(SAU_CTRL, 0) || !write(MPU_MAIR0, relocated_candidate().mair0) { return None; }
    for (index, region) in selected_lfrco_regions().iter().enumerate() {
        if !write(MPU_RNR, index as u32) || !write(MPU_RLAR, 0)
            || !write(MPU_RBAR, region.rbar) || !write(MPU_RLAR, region.rlar) { return None; }
    }
    for (index, region) in relocated_sau_candidate().iter().enumerate() {
        let rlar = (region.last & !31) | (u32::from(region.nonsecure_callable) << 1) | 1;
        if !write(SAU_RNR, index as u32) || !write(SAU_RLAR, 0)
            || !write(SAU_RBAR, region.first) || !write(SAU_RLAR, rlar) { return None; }
    }
    if !write(VTOR_NS, 0x0809_a000) || !write(SAU_CTRL, 1)
        || !write(MPU_CTRL, relocated_candidate().control) { return None; }
    let before = observe_prelock(&mut io)?;
    if !matches_relocated_lfrco_guard_configuration(&before) { return None; }
    if !write(SMU_M33CTRL, initial.m33ctrl | REQUIRED_LOCKS)
        || !matches_relocated_lfrco_guard_locked_transition(&before, &io.scalars()?) { return None; }
    Some(before)
}

#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
impl ProtectionReader for CandidateMmio {
    fn scalars(&mut self) -> Option<LockReadback> {
        Some(LockReadback {
            smu_status: Self::read(0x4400_8004), m33ctrl: Self::read(0x4400_8020), vtor_ns: Self::read(0xe002_ed08),
            mpu_mair0: Self::read(0xe002_edc0), mpu_control: Self::read(0xe002_ed94),
            sau_control: Self::read(0xe000_edd0),
        })
    }
    fn mpu_count(&mut self) -> Option<usize> { Some(((Self::read(0xe002_ed90) >> 8) & 0xff) as usize) }
    fn sau_count(&mut self) -> Option<usize> { Some((Self::read(0xe000_edd4) & 0xff) as usize) }
    fn mpu_selector(&mut self) -> Option<u32> { Some(Self::read(0xe002_ed98)) }
    fn sau_selector(&mut self) -> Option<u32> { Some(Self::read(0xe000_edd8)) }
    fn select_mpu(&mut self, index: u32) -> bool { Self::select(0xe002_ed98, index) }
    fn select_sau(&mut self, index: u32) -> bool { Self::select(0xe000_edd8, index) }
    fn mpu_region(&mut self) -> Option<Region> {
        Some(Region { rbar: Self::read(0xe002_ed9c), rlar: Self::read(0xe002_eda0) })
    }
    fn sau_region(&mut self) -> Option<Region> {
        Some(Region { rbar: Self::read(0xe000_eddc), rlar: Self::read(0xe000_ede0) })
    }
}










#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
pub unsafe fn observe_prelock_mmio() -> Option<ProtectionSnapshot> {
    observe_prelock(&mut CandidateMmio)
}





pub fn matches_candidate(snapshot: &ProtectionSnapshot) -> bool {
    snapshot.m33ctrl & REQUIRED_LOCKS == REQUIRED_LOCKS && matches_configuration(snapshot)
}

fn matches_configuration(snapshot: &ProtectionSnapshot) -> bool {
    matches_cpu_configuration(snapshot, candidate(), sau_candidate(), NS_FLASH_START)
}



pub fn matches_relocated_cpu_candidate(snapshot: &ProtectionSnapshot) -> bool {
    snapshot.m33ctrl & REQUIRED_LOCKS == REQUIRED_LOCKS
        && matches_cpu_configuration(snapshot, relocated_candidate(), relocated_sau_candidate(), 0x0809_a000)
}



pub fn matches_relocated_lfrco_guard_candidate(snapshot: &ProtectionSnapshot) -> bool {
    snapshot.m33ctrl & REQUIRED_LOCKS == REQUIRED_LOCKS
        && matches_relocated_lfrco_guard_configuration(snapshot)
}

fn matches_relocated_lfrco_guard_configuration(snapshot: &ProtectionSnapshot) -> bool {
    let base = relocated_candidate();
    matches_cpu_regions(snapshot, base.mair0, base.control,
        &selected_lfrco_regions(), relocated_sau_candidate(), 0x0809_a000)
}




pub fn matches_relocated_lfrco_guard_locked_transition(before: &ProtectionSnapshot, after: &LockReadback) -> bool {
    before.m33ctrl & REQUIRED_LOCKS == 0
        && matches_relocated_lfrco_guard_configuration(before)
        && after.smu_status & !1 == 0
        && after.m33ctrl & REQUIRED_LOCKS == REQUIRED_LOCKS
        && after.vtor_ns == before.vtor_ns
        && after.mpu_mair0 == before.mpu_mair0
        && after.mpu_control == before.mpu_control
        && after.sau_control == before.sau_control
}





pub fn matches_relocated_handoff_readback(
    before: &ProtectionSnapshot, after: &LockReadback,
    expected_peripherals: [u32; 2], observed_peripherals: [u32; 2],
    peripheral_privileged: [u32; 2], masters_privileged: u32,
    bus: &mut impl crate::dma_fence::Registers,
) -> bool {
    matches_relocated_lfrco_guard_locked_transition(before, after)
        && observed_peripherals == expected_peripherals
        && observed_peripherals[0] & (1 << 21) != 0
        && matches_up_privilege_candidate(observed_peripherals, peripheral_privileged, masters_privileged)
        && crate::dma_fence::check_tz_relocated_layout_candidate(bus).is_ok()
}




pub fn matches_relocated_handoff_candidate(
    before: &ProtectionSnapshot, after: &LockReadback,
    expected_peripherals: [u32; 2], observed_peripherals: [u32; 2],
    peripheral_privileged: [u32; 2], masters_privileged: u32,
    bus: &mut impl crate::dma_fence::Registers, irq_targets: [u32; 4],
    vectors: &[u32; 128], reset: u32, exception: u32, handlers: &[(i32, u32)],
) -> bool {
    matches_relocated_handoff_readback(before, after, expected_peripherals,
        observed_peripherals, peripheral_privileged, masters_privileged, bus)
        && irq_targets == RELOCATED_RADIO_ITNS
        && validate_relocated_radio_vectors(vectors, reset, exception, handlers, RELOCATED_NS_STACK_START)
}


#[cfg(any(test, feature = "composite-tz-burtc-clock-offline"))]
fn matches_relocated_cpu_permissions(query: impl Fn(u32) -> u32) -> bool {
    const NS_READ: u32 = 1 << 20;
    const NS_READ_WRITE: u32 = 1 << 21;
    const SECURE: u32 = 1 << 22;
    const NS_ACCESS: u32 = NS_READ | NS_READ_WRITE;

    let secure_addresses = [0x0807_0000, 0x0809_7ffc, 0x2000_0000, NS_DMA_START - 4];
    let gpio_pc_registers = [0x5003_c094, 0x5003_c0a0];
    let gpio_alias_offsets = [0, 0x1000, 0x2000, 0x3000];
    secure_addresses
        .into_iter()
        .all(|address| query(address) & (SECURE | NS_ACCESS) == SECURE)
        && query(0x0809_a000) & (SECURE | NS_ACCESS) == NS_READ
        && query(RELOCATED_NS_STACK_START) & (SECURE | NS_ACCESS) == NS_ACCESS
        && gpio_pc_registers.into_iter().all(|register| {
            gpio_alias_offsets
                .into_iter()
                .all(|offset| query(register + offset) & NS_ACCESS == 0)
        })
}












#[cfg(all(feature = "composite-tz-burtc-clock-offline", target_arch = "arm", target_os = "none"))]
pub unsafe fn verify_staged_relocated_candidate(handlers: &[(i32, u32)]) -> bool {
    use core::sync::atomic::Ordering;
    if RELOCATED_HANDOFF_STATE.load(Ordering::Acquire) != 2 { return false; }
    let handoff = unsafe { (&*core::ptr::addr_of!(RELOCATED_HANDOFF)).assume_init_ref() };
    let mut io = CandidateMmio;
    let Some(after) = io.scalars() else { return false };
    let ppu = [CandidateMmio::read(0x4400_8060), CandidateMmio::read(0x4400_8064)];
    let privileged = [CandidateMmio::read(0x4400_8040), CandidateMmio::read(0x4400_8044)];
    let masters = CandidateMmio::read(0x4400_8150);
    let mut expected = core::mem::MaybeUninit::<RailResources>::uninit();
    let initial_ppu = [u32::MAX, 0x003f_ffff];
    if unsafe { manekey_mg24_ble_resources_build_tz_rail_candidate(
        expected.as_mut_ptr(), initial_ppu.as_ptr(), 0x100,
    ) } != 1 { return false; }
    let expected = unsafe { expected.assume_init() };
    if expected.secure_bus_masters != 0x100 { return false; }
    let mut targets = [0; 4];
    for (i, target) in targets.iter_mut().enumerate() {
        *target = CandidateMmio::read(0xe000_e380 + i * 4);
    }
    let mut vectors = [0; 128];
    for (i, word) in vectors.iter_mut().enumerate() {
        *word = CandidateMmio::read(0x0809_a000 + i * 4);
    }
    let mut bus = crate::dma_fence::Mmio;
    if !matches_relocated_handoff_candidate(&handoff.before, &after, expected.secure_peripherals,
        ppu, privileged, masters, &mut bus, targets, &vectors, handoff.reset, handoff.exception, handlers)
        || io.scalars() != Some(after)
        || ppu != [CandidateMmio::read(0x4400_8060), CandidateMmio::read(0x4400_8064)]
        || privileged != [CandidateMmio::read(0x4400_8040), CandidateMmio::read(0x4400_8044)]
        || masters != CandidateMmio::read(0x4400_8150) { return false; }
    for (i, target) in targets.iter().enumerate() {
        if *target != CandidateMmio::read(0xe000_e380 + i * 4) { return false; }
    }
    matches_relocated_cpu_permissions(|address| cortex_m::asm::tta(address as *mut u32))
}

fn matches_cpu_configuration(snapshot: &ProtectionSnapshot, plan: Candidate, sau: [SauRegion; 8], vtor: u32) -> bool {
    matches_cpu_regions(snapshot, plan.mair0, plan.control, &plan.regions, sau, vtor)
}

fn matches_cpu_regions(snapshot: &ProtectionSnapshot, mair0: u32, control: u32,
    regions: &[Region], sau: [SauRegion; 8], vtor: u32) -> bool {
    if snapshot.smu_status & !1 != 0 || snapshot.vtor_ns != vtor
        || snapshot.mpu_mair0 != mair0
        || snapshot.mpu_control != control
        || !(regions.len()..=snapshot.mpu_regions.len()).contains(&snapshot.mpu_region_count)
        || snapshot.mpu_regions[..regions.len()] != *regions
        || snapshot.mpu_regions[regions.len()..snapshot.mpu_region_count]
            .iter().any(|region| region.rlar & 1 != 0)
        || snapshot.sau_control != 1 {
        return false;
    }
    snapshot.sau_regions.iter().zip(sau).all(|(observed, expected)| {
        let rlar = (expected.last & !31) | (u32::from(expected.nonsecure_callable) << 1) | 1;
        observed.rbar == expected.first && observed.rlar == rlar
    })
}






pub fn matches_locked_transition(before: &ProtectionSnapshot, after: &LockReadback) -> bool {
    before.m33ctrl & REQUIRED_LOCKS == 0
        && matches_configuration(before)
        && after.smu_status & !1 == 0
        && after.m33ctrl & REQUIRED_LOCKS == REQUIRED_LOCKS
        && after.vtor_ns == before.vtor_ns
        && after.mpu_mair0 == before.mpu_mair0
        && after.mpu_control == before.mpu_control
        && after.sau_control == before.sau_control
}

#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
#[repr(C)]
struct RailResources {
    windows: [Region; 8],
    secure_peripherals: [u32; 2],
    secure_bus_masters: u32,
}
#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
const _: () = assert!(core::mem::size_of::<RailResources>() == 76);

#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
unsafe extern "C" {
    fn manekey_mg24_ble_resources_build_tz_rail_candidate(
        output: *mut RailResources, secure: *const u32, masters: u32,
    ) -> i32;
}








#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
pub unsafe fn configure_rail_peripheral_candidate(io: &mut impl crate::dma_fence::Registers) -> Option<()> {
    let offsets = [0x04, 0x60, 0x64, 0x170];
    fn read(io: &mut impl crate::dma_fence::Registers) -> Option<[u32; 4]> {
        Some([io.read(0x04)?, io.read(0x60)?, io.read(0x64)?, io.read(0x170)?])
    }
    let initial = read(io)?;
    if initial != [0, u32::MAX, 0x003f_ffff, 0x100] || read(io)? != initial { return None; }
    let mut plan = core::mem::MaybeUninit::<RailResources>::uninit();
    if unsafe { manekey_mg24_ble_resources_build_tz_rail_candidate(
        plan.as_mut_ptr(), initial[1..3].as_ptr(), initial[3],
    ) } != 1 { return None; }
    let plan = unsafe { plan.assume_init() };
    if plan.secure_bus_masters != initial[3] || plan.secure_peripherals[1] & (1 << 4) == 0
        || plan.secure_peripherals[0] & (1 << 21) == 0 {
        return None;
    }
    let mut expected = initial;
    for index in 1..=2 {
        io.write(offsets[index], plan.secure_peripherals[index - 1]);
        io.barrier();
        expected[index] = plan.secure_peripherals[index - 1];
        if read(io)? != expected { return None; }
    }
    Some(())
}




#[cfg(all(feature = "composite-tz-owner-offline", target_arch = "arm", target_os = "none"))]
pub fn matches_rail_attribution(
    before: &ProtectionSnapshot,
    after: &LockReadback,
    live_peripherals: [u32; 2],
    bus: &mut impl crate::dma_fence::Registers,
) -> bool {
    let secure_reset = [u32::MAX, 0x003f_ffff];
    let mut plan = core::mem::MaybeUninit::<RailResources>::uninit();
    if unsafe {
        manekey_mg24_ble_resources_build_tz_rail_candidate(plan.as_mut_ptr(), secure_reset.as_ptr(), 0x100)
    } != 1 { return false; }
    let plan = unsafe { plan.assume_init() };
    plan.secure_bus_masters == 0x100
        && plan.secure_peripherals == live_peripherals
        && matches_locked_transition(before, after)
        && crate::dma_fence::check_tz_layout_candidate(bus).is_ok()
}



#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SauRegion {
    pub first: u32,
    pub last: u32,
    pub nonsecure_callable: bool,
}

pub const fn sau_candidate() -> [SauRegion; 8] {
    const fn ns(first: u32, last: u32) -> SauRegion {
        SauRegion {
            first,
            last,
            nonsecure_callable: false,
        }
    }
    [
        SauRegion {
            first: 0x0816_6000,
            last: 0x0816_6fff,
            nonsecure_callable: true,
        },
        ns(NS_FLASH_START, NS_FLASH_END - 1),
        ns(NS_DMA_START, NS_RAM_END - 1),
        ns(0x5000_4000, 0x500a_bfff),
        ns(0x5400_0000, 0x5400_3fff),
        ns(0x5a00_0000, 0x5a00_7fff),
        ns(0xb000_0000, 0xb000_4fff),
        ns(0xb800_0000, 0xba00_2fff),
    ]
}




pub const fn relocated_sau_candidate() -> [SauRegion; 8] {
    let mut regions = sau_candidate();
    regions[0] = SauRegion { first: 0x0809_8000, last: 0x0809_9fff, nonsecure_callable: true };
    regions[1] = SauRegion { first: 0x0809_a000, last: 0x0817_3fff, nonsecure_callable: false };
    regions
}



pub const fn relocated_candidate() -> Candidate {
    let mut plan = candidate();
    plan.regions[0] = Region { rbar: 0x0809_8000 | (3 << 1), rlar: 0x0809_9fe0 | 1 };
    plan.regions[1] = Region { rbar: 0x0809_a000 | (3 << 1), rlar: 0x0817_3fe0 | 1 };
    plan
}






pub const fn candidate() -> Candidate {
    const fn region(first: u32, last: u32, read_only: bool, execute_never: bool) -> Region {
        let ap = if read_only { 3 } else { 1 };
        Region {
            rbar: first | (ap << 1) | execute_never as u32,
            rlar: (last & !31) | 1,
        }
    }
    Candidate {
        mair0: 0x44,
        control: 3,
        regions: [
            region(0x0816_6000, 0x0816_6fff, true, false),
            region(NS_FLASH_START, NS_FLASH_END - 1, true, false),
            region(NS_RAM_START, NS_RAM_END - 1, false, true),
        ],
    }
}
