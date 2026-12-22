use core::cell::RefCell;
use critical_section::Mutex;

struct State {
    controller: bool,
    paired: bool,
}
static RESERVED: Mutex<RefCell<State>> = Mutex::new(RefCell::new(State {
    controller: false,
    paired: false,
}));


pub(crate) struct FlashReservation;


pub(crate) struct ControllerReservation;


pub(crate) struct PairedReservation {
    #[cfg(any(test, feature = "f411-idle-physical-erase-contract"))]
    authorization: Option<PhysicalAuthorization>,
}

#[cfg(any(test, feature = "f411-idle-physical-erase-contract"))]
struct PhysicalAuthorization {
    bank: core::cell::Cell<Option<usize>>,
    phase: core::cell::Cell<PhysicalPhase>,
}
#[cfg(any(test, feature = "f411-idle-physical-erase-contract"))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum PhysicalPhase {
    EraseReady,
    Erasing,
    ProgramReady,
    Fault,
}

// Participating Flash owners serialize through this reservation. DMA/debugger
// and hardware execution require separate qualification before physical use.
unsafe impl manekey::paired_journal::ExclusiveReservation for &mut FlashReservation {}
unsafe impl manekey::paired_journal::ExclusiveReservation for FlashReservation {}
// All paired-sector mutation paths must hold either this token or the combined
// reservation. Physical mutation requires the explicit candidate feature.
unsafe impl manekey::paired_journal::ExclusiveReservation for PairedReservation {
    fn permits_physical_erase(&self, bank: usize) -> bool {
        #[cfg(any(test, feature = "f411-idle-physical-erase-contract"))]
        if let Some(auth) = &self.authorization {
            if bank < 2
                && auth.bank.get().is_none_or(|bound| bound == bank)
                && auth.phase.get() == PhysicalPhase::EraseReady
            {
                auth.bank.set(Some(bank));
                auth.phase.set(PhysicalPhase::Erasing);
                return true;
            }
        }
        let _ = bank;
        false
    }
    fn finish_physical_erase(&self, bank: usize, success: bool) {
        #[cfg(any(test, feature = "f411-idle-physical-erase-contract"))]
        if let Some(auth) = &self.authorization {
            if auth.bank.get() == Some(bank) && auth.phase.get() == PhysicalPhase::Erasing {
                auth.phase.set(if success {
                    PhysicalPhase::ProgramReady
                } else {
                    PhysicalPhase::Fault
                });
            } else {
                auth.phase.set(PhysicalPhase::Fault);
            }
        }
        let _ = (bank, success);
    }
    fn permits_physical_program(&self, bank: usize) -> bool {
        #[cfg(any(test, feature = "f411-idle-physical-erase-contract"))]
        if let Some(auth) = &self.authorization {
            return auth.bank.get() == Some(bank)
                && auth.phase.get() == PhysicalPhase::ProgramReady;
        }
        let _ = bank;
        false
    }
}
unsafe impl manekey::paired_journal::ExclusiveReservation for &mut PairedReservation {
    fn permits_physical_erase(&self, bank: usize) -> bool {
        (**self).permits_physical_erase(bank)
    }
    fn finish_physical_erase(&self, bank: usize, success: bool) {
        (**self).finish_physical_erase(bank, success);
    }
    fn permits_physical_program(&self, bank: usize) -> bool {
        (**self).permits_physical_program(bank)
    }
}

impl FlashReservation {
    pub(crate) fn acquire() -> Result<Self, ()> {
        critical_section::with(|cs| {
            let mut reserved = RESERVED.borrow(cs).borrow_mut();
            if reserved.controller || reserved.paired {
                return Err(());
            }
            reserved.controller = true;
            reserved.paired = true;
            Ok(Self)
        })
    }
}

impl Drop for FlashReservation {
    fn drop(&mut self) {
        critical_section::with(|cs| {
            let mut state = RESERVED.borrow(cs).borrow_mut();
            state.controller = false;
            state.paired = false;
        });
    }
}

impl ControllerReservation {
    pub(crate) fn acquire() -> Result<Self, ()> {
        critical_section::with(|cs| {
            let mut state = RESERVED.borrow(cs).borrow_mut();
            if state.controller {
                return Err(());
            }
            state.controller = true;
            Ok(Self)
        })
    }
}
impl Drop for ControllerReservation {
    fn drop(&mut self) {
        critical_section::with(|cs| RESERVED.borrow(cs).borrow_mut().controller = false);
    }
}
impl PairedReservation {
    pub(crate) fn acquire() -> Result<Self, ()> {
        critical_section::with(|cs| {
            let mut state = RESERVED.borrow(cs).borrow_mut();
            if state.paired {
                return Err(());
            }
            state.paired = true;
            Ok(Self {
                #[cfg(any(test, feature = "f411-idle-physical-erase-contract"))]
                authorization: None,
            })
        })
    }
    #[cfg(any(
        test,
        feature = "f411-physical-idle-candidate",
        feature = "f411-fido-request-physical-candidate"
    ))]
    pub(crate) fn acquire_for_physical() -> Result<Self, ()> {
        let mut reservation = Self::acquire()?;
        reservation.authorization = Some(PhysicalAuthorization {
            bank: core::cell::Cell::new(None),
            phase: core::cell::Cell::new(PhysicalPhase::EraseReady),
        });
        Ok(reservation)
    }
}
impl Drop for PairedReservation {
    fn drop(&mut self) {
        critical_section::with(|cs| RESERVED.borrow(cs).borrow_mut().paired = false);
    }
}
