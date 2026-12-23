


pub struct TrustedOwnerGate(portable_atomic::AtomicU8);

impl TrustedOwnerGate {
    pub const fn new() -> Self {
        Self(portable_atomic::AtomicU8::new(0))
    }

    pub fn try_enter(&self) -> Option<TrustedOwnerGuard<'_>> {
        use core::sync::atomic::Ordering;
        self.0
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        Some(TrustedOwnerGuard {
            gate: self,
            finished: false,
        })
    }
}

pub struct TrustedOwnerGuard<'a> {
    gate: &'a TrustedOwnerGate,
    finished: bool,
}

impl TrustedOwnerGuard<'_> {
    pub fn finish(mut self) {
        self.finished = true;
        self.gate.0.store(0, core::sync::atomic::Ordering::Release);
    }
}

impl Drop for TrustedOwnerGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.gate.0.store(2, core::sync::atomic::Ordering::Release);
        }
    }
}


pub struct TrustedWorkerState<'a> {
    owner: &'a TrustedOwnerGate,
    active: portable_atomic::AtomicBool,
    fault: portable_atomic::AtomicBool,
}

impl<'gate> TrustedWorkerState<'gate> {
    pub const fn new(owner: &'gate TrustedOwnerGate) -> Self {
        Self {
            owner,
            active: portable_atomic::AtomicBool::new(false),
            fault: portable_atomic::AtomicBool::new(false),
        }
    }
    pub fn active(&self) -> bool {
        self.active.load(core::sync::atomic::Ordering::Acquire)
    }
    pub fn fault(&self) -> bool {
        self.fault.load(core::sync::atomic::Ordering::Acquire)
    }

    pub fn try_start<'a>(
        &'a self,
        owner: &TrustedOwnerGuard<'_>,
        fido_busy: bool,
    ) -> Option<TrustedWorkerPermit<'a>> {
        use core::sync::atomic::Ordering;
        if !core::ptr::eq(self.owner, owner.gate)
            || fido_busy
            || self.fault()
            || self
                .active
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return None;
        }
        // A finishing worker can publish a fault between the first check and reservation.
        if self.fault() {
            self.active.store(false, Ordering::Release);
            return None;
        }
        Some(TrustedWorkerPermit {
            state: self,
            finished: false,
        })
    }
}

pub struct TrustedWorkerPermit<'a> {
    state: &'a TrustedWorkerState<'a>,
    finished: bool,
}
impl TrustedWorkerPermit<'_> {
    pub fn finish(mut self, success: bool) {
        use core::sync::atomic::Ordering;
        if !success {
            self.state.fault.store(true, Ordering::Release);
        }
        self.state.active.store(false, Ordering::Release);
        self.finished = true;
    }
}
impl Drop for TrustedWorkerPermit<'_> {
    fn drop(&mut self) {
        use core::sync::atomic::Ordering;
        if !self.finished {
            self.state.fault.store(true, Ordering::Release);
            self.state.active.store(false, Ordering::Release);
        }
    }
}
