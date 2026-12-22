



use esp_hal::riscv::register::{
    Permission, Range, pmpaddr0, pmpaddr1, pmpaddr2, pmpaddr3, pmpaddr4, pmpaddr5, pmpaddr6,
    pmpaddr7, pmpaddr8, pmpaddr9, pmpaddr10, pmpaddr11, pmpaddr12, pmpaddr13, pmpaddr14, pmpcfg0,
    pmpcfg1, pmpcfg2, pmpcfg3,
};
use manekey::boundary::riscv_pmp::napot_csr_addr;

const RAM_START: usize = 0x4080_0000;
const RAM_END: usize = 0x4085_0000;
const XIP_START: usize = 0x4200_0000;
const MEDIA_START: usize = 0x421c_0000;
const MEDIA_SIZE: usize = 0x40000;
const MMIO_START: usize = 0x6000_0000;
const MMIO_SIZE: usize = 0x100000;


pub fn ap_private_flash_region_allowed(base: u32, len: u32) -> bool {
    base >= 0x1d_0000 && len != 0 && base.checked_add(len).is_some_and(|end| end <= 0x21_0000)
}

#[derive(Clone, Copy)]
pub struct Region {
    pub start: usize,
    pub end: usize,
}

impl Region {
    fn valid(self, min: usize, max: usize) -> bool {
        self.start >= min
            && self.start < self.end
            && self.end <= max
            && self.start & 3 == 0
            && self.end & 3 == 0
    }

    fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}

pub struct Layout {
    pub public_constants: Option<Region>,
    pub shared: Region,
    pub user_stack: Region,
    pub user_text: Region,
    pub machine_private: Region,
}

impl Layout {
    fn valid(&self) -> bool {
        let constants_valid = self.public_constants.is_none_or(|c| {
            c.valid(RAM_START, RAM_END)
                && !c.overlaps(self.shared)
                && !c.overlaps(self.user_stack)
                && !c.overlaps(self.machine_private)
        });
        constants_valid
            && self.shared.valid(RAM_START, RAM_END)
            && self.user_stack.valid(RAM_START, RAM_END)
            && self.machine_private.valid(RAM_START, RAM_END)
            && self.user_text.valid(XIP_START, MEDIA_START)
            && !self.shared.overlaps(self.user_stack)
            && !self.shared.overlaps(self.machine_private)
            && !self.user_stack.overlaps(self.machine_private)
    }
}

fn known_boot_configuration() -> bool {
    pmpcfg0::read().bits == 0x008d_809f
        && pmpcfg1::read().bits == 0x000f_0000
        && pmpcfg2::read().bits == 0x1f00_001d
        && pmpcfg3::read().bits == 0x009b_0000
        && pmpaddr0::read() == 0x09ff_ffff
        && pmpaddr1::read() == 0x1000_0000
        && pmpaddr2::read() == 0x1000_8000
        && pmpaddr5::read() == 0x1020_0000
        && pmpaddr6::read() == 0x1021_4000
        && pmpaddr8::read() == 0x108f_ffff
        && pmpaddr11::read() == 0x1400_01ff
        && pmpaddr14::read() == 0x1801_ffff
}









pub unsafe fn install_candidate(layout: &Layout) -> bool {
    if !layout.valid() || !known_boot_configuration() {
        return false;
    }
    unsafe {
        pmpaddr3::write(napot_csr_addr(MMIO_START, MMIO_SIZE));
        pmpcfg0::set_pmp(3, Range::NAPOT, Permission::NONE, false);
        pmpaddr4::write(napot_csr_addr(MEDIA_START, MEDIA_SIZE));
        pmpcfg1::set_pmp(0, Range::NAPOT, Permission::NONE, false);
        pmpaddr5::write(layout.shared.start >> 2);
        pmpcfg1::set_pmp(1, Range::OFF, Permission::NONE, false);
        pmpaddr6::write(layout.shared.end >> 2);
        pmpcfg1::set_pmp(2, Range::TOR, Permission::RW, false);
        pmpaddr7::write(layout.user_stack.start >> 2);
        pmpcfg1::set_pmp(3, Range::OFF, Permission::NONE, false);
        pmpaddr8::write(layout.user_stack.end >> 2);
        pmpcfg2::set_pmp(0, Range::TOR, Permission::RW, false);
        pmpaddr9::write(layout.user_text.start >> 2);
        pmpcfg2::set_pmp(1, Range::OFF, Permission::NONE, false);
        pmpaddr10::write(layout.user_text.end >> 2);
        pmpcfg2::set_pmp(2, Range::TOR, Permission::RX, false);
        pmpcfg2::set_pmp(3, Range::OFF, Permission::NONE, false);
        if let Some(constants) = layout.public_constants {
            pmpaddr12::write(constants.start >> 2);
            pmpcfg3::set_pmp(0, Range::OFF, Permission::NONE, false);
            pmpaddr13::write(constants.end >> 2);
            pmpcfg3::set_pmp(1, Range::TOR, Permission::R, false);
        }
    }
    pmpcfg0::read().bits == 0x188d_809f
        && pmpcfg1::read().bits == 0x000b_0018
        && pmpcfg2::read().bits == 0x000d_000b
        && pmpcfg3::read().bits
            == if layout.public_constants.is_some() {
                0x009b_0900
            } else {
                0x009b_0000
            }
        && pmpaddr3::read() == napot_csr_addr(MMIO_START, MMIO_SIZE)
        && pmpaddr4::read() == napot_csr_addr(MEDIA_START, MEDIA_SIZE)
        && pmpaddr5::read() == layout.shared.start >> 2
        && pmpaddr6::read() == layout.shared.end >> 2
        && pmpaddr7::read() == layout.user_stack.start >> 2
        && pmpaddr8::read() == layout.user_stack.end >> 2
        && pmpaddr9::read() == layout.user_text.start >> 2
        && pmpaddr10::read() == layout.user_text.end >> 2
        && layout
            .public_constants
            .is_none_or(|c| pmpaddr12::read() == c.start >> 2 && pmpaddr13::read() == c.end >> 2)
        && pmpaddr14::read() == 0x1801_ffff
}
