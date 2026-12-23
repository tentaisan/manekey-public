
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    incarnation: u32,
    generation: u32,
    slot: u8,
    sequence: u8,
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnerIdentity {
    pub generation: u32,
    pub slot: u8,
    pub sequence: u8,
    pub incarnation: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundTicket {
    ticket: Ticket,
    owner: OwnerIdentity,
}
impl BoundTicket {
    pub fn bind(ticket: Ticket, owner: OwnerIdentity) -> Option<Self> {
        (owner.incarnation != 0
            && ticket.generation == owner.generation
            && ticket.slot == owner.slot
            && ticket.sequence == owner.sequence)
            .then_some(Self { ticket, owner })
    }
    pub fn matches(self, ticket: Option<Ticket>, owner: Option<OwnerIdentity>) -> bool {
        ticket == Some(self.ticket) && owner == Some(self.owner)
    }
    pub fn ticket(self) -> Ticket {
        self.ticket
    }
    pub fn owner(self) -> OwnerIdentity {
        self.owner
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferStatus {
    Pending,
    Complete,
    Invalid,
}



pub fn wait_fresh(
    ticket: Ticket,
    deadline: u32,
    now: impl FnMut() -> u32,
    turn: impl FnMut(),
    current: impl FnMut() -> Option<Ticket>,
    take: impl FnMut(Ticket) -> bool,
) -> bool {
    wait_fresh_detail(ticket, deadline, now, turn, current, take).is_ok()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitFailure {
    Deadline,
    RequestChanged,
    IterationLimit,
}

fn wait_fresh_detail(
    ticket: Ticket,
    deadline: u32,
    mut now: impl FnMut() -> u32,
    mut turn: impl FnMut(),
    mut current: impl FnMut() -> Option<Ticket>,
    mut take: impl FnMut(Ticket) -> bool,
) -> Result<(), WaitFailure> {
    for _ in 0..4096 {
        if (deadline.wrapping_sub(now()) as i32) <= 0 {
            return Err(WaitFailure::Deadline);
        }
        if current() != Some(ticket) {
            return Err(WaitFailure::RequestChanged);
        }
        turn();
        if (deadline.wrapping_sub(now()) as i32) <= 0 {
            return Err(WaitFailure::Deadline);
        }
        if current() != Some(ticket) {
            return Err(WaitFailure::RequestChanged);
        }
        if take(ticket) {
            return Ok(());
        }
    }
    Err(WaitFailure::IterationLimit)
}



pub fn wait_idle_then_fresh(
    ticket: Ticket,
    deadline: u32,
    mut now: impl FnMut() -> u32,
    mut drain_turn: impl FnMut(),
    mut extension_turn: impl FnMut(),
    mut current: impl FnMut() -> Option<Ticket>,
    mut clear_if_idle: impl FnMut() -> bool,
    mut take: impl FnMut(Ticket) -> bool,
) -> Result<(), (bool, WaitFailure)> {
    wait_fresh_detail(
        ticket,
        deadline,
        &mut now,
        &mut drain_turn,
        &mut current,
        |_| clear_if_idle(),
    )
    .map_err(|error| (false, error))?;
    wait_fresh_detail(
        ticket,
        deadline,
        &mut now,
        &mut extension_turn,
        &mut current,
        &mut take,
    )
    .map_err(|error| (true, error))
}

pub struct Candidate {
    next: u32,
    request: Option<Ticket>,
    remaining: Option<usize>,
    rx_generation: Option<u32>,
    optional_zlp_generation: Option<u32>,
    pending_extension: bool,
    extension_token: Option<u32>,
    exhausted: bool,
    ambiguous: bool,
}
impl Candidate {
    pub const fn new() -> Self {
        Self {
            next: 0,
            request: None,
            remaining: None,
            rx_generation: None,
            optional_zlp_generation: None,
            pending_extension: false,
            extension_token: None,
            exhausted: false,
            ambiguous: false,
        }
    }
    pub fn revoke(&mut self) {
        self.request = None;
        self.remaining = None;
        self.rx_generation = None;
        self.optional_zlp_generation = None;
        self.pending_extension = false;
        self.extension_token = None;
    }
    pub fn reset(&mut self) {
        self.revoke();
        self.ambiguous = false;
    }

    pub fn receive(&mut self, generation: u32, packet: &[u8]) {
        if self.exhausted || self.ambiguous {
            return;
        }
        if packet.is_empty() && self.optional_zlp_generation == Some(generation) {
            self.optional_zlp_generation = None;
            return;
        }
        if let Some(remaining) = self.remaining {
            if self.rx_generation != Some(generation)
                || packet.is_empty()
                || packet.len() > remaining
                || packet.len() > 64
            {
                self.revoke();
                self.ambiguous = true;
                return;
            }
            let left = remaining - packet.len();
            self.remaining = (left != 0).then_some(left);
            if left == 0 {
                self.rx_generation = None;
                self.optional_zlp_generation = (packet.len() == 64).then_some(generation);
            }
            return;
        }
        self.revoke();
        let Some(next) = self.next.checked_add(1) else {
            self.exhausted = true;
            return;
        };
        self.next = next;
        if packet.len() < 10 || packet.len() > 64 {
            self.ambiguous = true;
            return;
        }
        let length = u32::from_le_bytes([packet[1], packet[2], packet[3], packet[4]]) as usize;
        let Some(total) = length.checked_add(10) else {
            self.ambiguous = true;
            return;
        };
        if total > 4108 || packet.len() > total {
            self.ambiguous = true;
            return;
        }
        if packet[0] == 0x6f && packet[5] == 0 {
            self.request = Some(Ticket {
                incarnation: next,
                generation,
                slot: packet[5],
                sequence: packet[6],
            });
        }
        self.remaining = (total != packet.len()).then_some(total - packet.len());
        self.rx_generation = self.remaining.map(|_| generation);
        if total == packet.len() && packet.len() == 64 {
            self.optional_zlp_generation = Some(generation);
        }
    }
    pub fn ticket(&self) -> Option<Ticket> {
        if self.remaining.is_some() {
            None
        } else {
            self.request
        }
    }
    pub fn extension_token(&self) -> Option<u32> {
        self.extension_token
    }

    pub fn queued(&mut self) {
        self.pending_extension = false;
        self.extension_token = None;
    }
    pub fn begin(&mut self, generation: u32, packet: &[u8]) {
        self.queued();
        let Some(request) = self.ticket() else {
            return;
        };
        self.pending_extension = generation == request.generation
            && packet.len() == 10
            && packet[0] == 0x80
            && packet[1..5] == [0; 4]
            && packet[5] == request.slot
            && packet[6] == request.sequence
            && packet[7] & 0xc0 == 0x80
            && packet[8] != 0;
    }
    pub fn written(&mut self, success: bool, token: u32) {
        if self.pending_extension && success && token != 0 {
            self.extension_token = Some(token);
        }
        self.pending_extension = false;
    }

    pub fn take(
        &mut self,
        ticket: Ticket,
        current_generation: u32,
        token: u32,
        xfrc: bool,
    ) -> bool {
        let observed = self.extension_token.take();
        xfrc && current_generation == ticket.generation
            && self.ticket() == Some(ticket)
            && token != 0
            && observed == Some(token)
    }
    pub fn take_status(
        &mut self,
        ticket: Ticket,
        generation: u32,
        token: u32,
        status: TransferStatus,
    ) -> bool {
        if generation != ticket.generation
            || self.ticket() != Some(ticket)
            || status == TransferStatus::Invalid
        {
            self.revoke();
            return false;
        }
        if status == TransferStatus::Pending {
            return false;
        }
        self.take(ticket, generation, token, true)
    }
    pub fn start<T>(
        &mut self,
        ticket: Ticket,
        generation: u32,
        token: u32,
        xfrc: bool,
        action: impl FnOnce() -> T,
    ) -> Option<T> {
        self.take(ticket, generation, token, xfrc).then(action)
    }
}
