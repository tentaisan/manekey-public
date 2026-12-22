// SPDX-License-Identifier: AGPL-3.0-only

use manekey::{
    authorization::{RequestScope, VerificationProvider, VerificationStatus},
    presence::{ManualPresenceState, PresenceStatus},
};
use std::{
    io::{self, Read},
    sync::{Arc, Mutex},
    time::Instant,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Input {
    Accept { verb: Verb, request: u64 },
    Cancel(u64),
    Deny,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verb {
    Confirm,
    Initialize,
    Reset,
    Delete,
}
impl Verb {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Confirm => "confirm",
            Self::Initialize => "initialize",
            Self::Reset => "reset",
            Self::Delete => "delete",
        }
    }
}
pub fn parse_input(line: &[u8]) -> Option<Input> {
    if line.len() > 64 {
        return None;
    }
    let text = std::str::from_utf8(line).ok()?;
    if text == "deny" {
        return Some(Input::Deny);
    }
    let mut fields = text.split_ascii_whitespace();
    let verb = fields.next()?;
    let request = fields.next()?.parse().ok()?;
    if fields.next().is_some() {
        return None;
    }
    Some(match verb {
        "confirm" => Input::Accept {
            verb: Verb::Confirm,
            request,
        },
        "initialize" => Input::Accept {
            verb: Verb::Initialize,
            request,
        },
        "reset" => Input::Accept {
            verb: Verb::Reset,
            request,
        },
        "delete" => Input::Accept {
            verb: Verb::Delete,
            request,
        },
        "cancel" => Input::Cancel(request),
        _ => return None,
    })
}

pub trait InputSink: Send + 'static {
    fn submit(&self, input: Input) -> bool;
    fn closed(&self) {}
}
pub fn read_input(sink: impl InputSink) {
    let mut input = io::stdin().lock();
    let mut line = Vec::with_capacity(64);
    let mut oversized = false;
    loop {
        let mut byte = [0];
        if input.read_exact(&mut byte).is_err() {
            sink.closed();
            return;
        }
        if byte[0] == b'\n' {
            if !oversized {
                if let Some(command) = parse_input(&line) {
                    let _ = sink.submit(command);
                }
            }
            line.clear();
            oversized = false;
        } else if line.len() < 64 {
            line.push(byte[0]);
        } else {
            oversized = true;
        }
    }
}

struct Shared {
    state: ManualPresenceState,
    origin: Instant,
    scope: Option<RequestScope>,
    token: Option<u64>,
    verb: Verb,
    closed: bool,
}
impl Shared {
    fn now(&self) -> u64 {
        self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64
    }
}
#[derive(Clone)]
pub struct CliConfirmations(Arc<Mutex<Shared>>);
impl CliConfirmations {
    pub fn new(timeout_ms: u64) -> io::Result<Self> {
        let mut seed = [0; 8];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
        Ok(Self::seeded(timeout_ms, u64::from_ne_bytes(seed) >> 1))
    }
    fn seeded(timeout_ms: u64, seed: u64) -> Self {
        Self(Arc::new(Mutex::new(Shared {
            state: ManualPresenceState::with_generation(timeout_ms, seed),
            origin: Instant::now(),
            scope: None,
            token: None,
            verb: Verb::Confirm,
            closed: false,
        })))
    }
    pub fn provider(&self, verb: Verb) -> Confirmation {
        Confirmation {
            hub: self.clone(),
            verb,
            token: None,
        }
    }
    pub fn start_input(&self) {
        let hub = self.clone();
        std::thread::spawn(move || read_input(hub));
    }
    fn release(&self, token: u64) {
        if let Ok(mut shared) = self.0.lock() {
            if shared.token == Some(token) {
                shared.state.cancel();
                shared.scope = None;
                shared.token = None;
            }
        }
    }
}
impl InputSink for CliConfirmations {
    fn submit(&self, input: Input) -> bool {
        let Ok(mut shared) = self.0.lock() else {
            return false;
        };
        let now = shared.now();
        match input {
            Input::Accept { verb, request } if verb == shared.verb => {
                shared.state.confirm(request, now)
            }
            Input::Cancel(request) if shared.state.pending_request(now) == Some(request) => {
                shared.state.cancel();
                true
            }
            Input::Deny if shared.scope.is_some() => {
                shared.state.cancel();
                true
            }
            _ => false,
        }
    }
    fn closed(&self) {
        if let Ok(mut shared) = self.0.lock() {
            shared.closed = true;
            let now = shared.now();
            if shared.state.poll(now) != PresenceStatus::Confirmed {
                shared.state.cancel();
            }
        }
    }
}

pub struct Confirmation {
    hub: CliConfirmations,
    verb: Verb,
    token: Option<u64>,
}
impl VerificationProvider for Confirmation {
    fn begin(&mut self, scope: RequestScope) -> VerificationStatus {
        let Ok(mut shared) = self.hub.0.lock() else {
            return VerificationStatus::Unavailable;
        };
        if shared.closed || shared.scope.is_some() {
            return VerificationStatus::Unavailable;
        }
        let now = shared.now();
        let Some(token) = shared.state.begin_wait(now) else {
            return VerificationStatus::Unavailable;
        };
        shared.scope = Some(scope);
        shared.token = Some(token);
        shared.verb = self.verb;
        self.token = Some(token);
        eprintln!(
            "Confirm {} {token}: type {} {token} or cancel {token}",
            self.verb.label(),
            self.verb.label()
        );
        eprintln!(
            "context app={:?} operation={:?} target={:?} connection={} generation={} request={} pin=none touch=virtual uv=local-confirmation",
            scope.application,
            scope.operation,
            scope.object,
            scope.connection,
            scope.generation,
            scope.request
        );
        VerificationStatus::Pending
    }
    fn poll(&mut self) -> VerificationStatus {
        let Ok(mut shared) = self.hub.0.lock() else {
            return VerificationStatus::Unavailable;
        };
        let Some(_) = self.token else {
            return VerificationStatus::Unavailable;
        };
        if shared.token != self.token {
            self.token = None;
            return VerificationStatus::Unavailable;
        }
        let now = shared.now();
        match shared.state.poll(now) {
            PresenceStatus::Pending => VerificationStatus::Pending,
            PresenceStatus::Confirmed => {
                shared.state.cancel();
                shared.scope = None;
                shared.token = None;
                self.token = None;
                VerificationStatus::Verified
            }
            PresenceStatus::TimedOut => {
                shared.scope = None;
                shared.token = None;
                self.token = None;
                VerificationStatus::Denied
            }
        }
    }
    fn cancel(&mut self) {
        if let Some(token) = self.token.take() {
            self.hub.release(token);
        }
    }
}
impl Drop for Confirmation {
    fn drop(&mut self) {
        self.cancel();
    }
}
