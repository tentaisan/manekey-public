

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventReceipt {
    Accepted,
    Rejected,
    Handled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventPollError {
    Busy,
    Rejected,
    InvalidData,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventStep {
    Idle,
    Retry,
    Processed,
}

pub trait EventOperations {

    fn pump(&mut self) -> Result<bool, EventPollError>;
    fn receive(&mut self) -> Result<Option<([u32; 3], EventReceipt)>, EventPollError>;
    fn acknowledge(
        &mut self,
        ticket: [u32; 3],
        receipt: EventReceipt,
    ) -> Result<(), EventPollError>;
}

pub struct EventFlow {
    pending: Option<([u32; 3], EventReceipt)>,
    followup_pending: bool,
    fault: bool,
}

impl EventFlow {
    pub const fn new() -> Self {
        Self {
            pending: None,
            followup_pending: false,
            fault: false,
        }
    }

    pub fn step(
        &mut self,
        operations: &mut impl EventOperations,
    ) -> Result<EventStep, EventPollError> {
        if self.fault {
            return Err(EventPollError::Rejected);
        }
        if self.followup_pending {
            return match operations.pump() {
                Ok(true) => {
                    self.followup_pending = false;
                    Ok(EventStep::Processed)
                }
                Err(EventPollError::Busy) => Ok(EventStep::Retry),
                _ => {
                    self.fault = true;
                    Err(EventPollError::Rejected)
                }
            };
        }
        if self.pending.is_none() {
            match operations.pump() {
                Ok(_) => {}
                Err(EventPollError::Busy) => return Ok(EventStep::Retry),
                Err(error) => {
                    self.fault = true;
                    return Err(error);
                }
            }
            match operations.receive() {
                Ok(None) => return Ok(EventStep::Idle),
                Ok(Some(receipt)) => self.pending = Some(receipt),
                Err(EventPollError::Busy) => return Ok(EventStep::Retry),
                Err(error) => {
                    self.fault = true;
                    return Err(error);
                }
            }
        }
        let Some((ticket, receipt)) = self.pending else {
            unreachable!()
        };
        match operations.acknowledge(ticket, receipt) {
            Ok(()) => {
                self.pending = None;
                self.followup_pending = true;
                Ok(EventStep::Retry)
            }
            Err(EventPollError::Busy) => Ok(EventStep::Retry),
            Err(error) => {
                self.fault = true;
                Err(error)
            }
        }
    }
}

impl Default for EventFlow {
    fn default() -> Self {
        Self::new()
    }
}
