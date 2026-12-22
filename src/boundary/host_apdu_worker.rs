

use crate::frontend::apdu::{ApduHandler, ApduOutcome, ApduReply};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

const OPEN: u8 = 0;
const ABORTED: u8 = 1;
const COMMITTING: u8 = 2;
const DONE: u8 = 3;


pub trait ApduWorkerContext: Send + 'static {
    fn begin_apdu(&mut self, command: &[u8]) -> Result<(), u16>;

    fn finish_apdu(&mut self, accepted: bool) -> Result<(), u16>;
}

enum Command {
    Execute {
        id: u64,
        bytes: Zeroizing<Vec<u8>>,
        gate: Arc<AtomicU8>,
        deadline: Instant,
    },
    Disconnect,
    Stop,
}
enum Event {
    Prepared(u64),
    Finished {
        id: u64,
        bytes: Zeroizing<Vec<u8>>,
        status: u16,
        faulted: bool,
    },
}
struct Pending {
    id: u64,
    gate: Arc<AtomicU8>,
    deadline: Instant,
    cancelled: bool,
}


pub struct HostApduWorker<const R: usize, const S: usize> {
    commands: SyncSender<Command>,
    events: Receiver<Event>,
    decisions: SyncSender<(u64, bool)>,
    thread: Option<JoinHandle<()>>,
    pending: Option<Pending>,
    next_id: u64,
    timeout: Duration,
    response: [u8; S],
    poisoned: bool,
}

impl<const R: usize, const S: usize> HostApduWorker<R, S> {
    pub fn spawn<C: ApduWorkerContext, A: ApduHandler<C> + Send + 'static>(
        mut context: C,
        mut app: A,
        timeout: Duration,
    ) -> std::io::Result<Self> {
        if timeout.is_zero() || R < 4 || S == 0 {
            return Err(std::io::Error::other("invalid APDU worker bounds"));
        }
        let (commands, requests) = mpsc::sync_channel(2);
        let (events_tx, events) = mpsc::sync_channel(2);
        let (decisions, acknowledgements) = mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("manekey-apdu".into())
            .spawn(move || {
                while let Ok(command) = requests.recv() {
                    let Command::Execute {
                        id,
                        bytes,
                        gate,
                        deadline,
                    } = command
                    else {
                        app.disconnect(&mut context);
                        if matches!(command, Command::Stop) {
                            break;
                        }
                        continue;
                    };
                    while acknowledgements.try_recv().is_ok() {}
                    let begun =
                        if gate.load(Ordering::Acquire) != OPEN || Instant::now() >= deadline {
                            Err(0x6985)
                        } else {
                            context.begin_apdu(&bytes)
                        };
                    let mut valid = begun.is_ok();
                    let mut result = match begun {
                        Err(status) => Some((status, Zeroizing::new(Vec::new()))),
                        Ok(())
                            if gate.load(Ordering::Acquire) != OPEN
                                || Instant::now() >= deadline =>
                        {
                            valid = false;
                            Some((0x6985, Zeroizing::new(Vec::new())))
                        }
                        Ok(()) => match app.handle_apdu(&mut context, &bytes) {
                            ApduOutcome::Reply(reply) if reply.data.len() <= S => {
                                Some((reply.status_word, Zeroizing::new(reply.data.to_vec())))
                            }
                            ApduOutcome::Deferred => None,
                            _ => {
                                valid = false;
                                Some((0x6f00, Zeroizing::new(Vec::new())))
                            }
                        },
                    };
                    while result.is_none()
                        && gate.load(Ordering::Acquire) == OPEN
                        && Instant::now() < deadline
                    {
                        if let Some(reply) = app.poll_deferred(&mut context) {
                            result = Some(if reply.data.len() <= S {
                                (reply.status_word, Zeroizing::new(reply.data.to_vec()))
                            } else {
                                valid = false;
                                (0x6f00, Zeroizing::new(Vec::new()))
                            });
                        } else {
                            thread::sleep(Duration::from_millis(1));
                        }
                    }
                    let prepared = valid && result.is_some();
                    let sent = events_tx.send(Event::Prepared(id)).is_ok();
                    let accepted = if prepared && sent {
                        loop {
                            if gate.load(Ordering::Acquire) != OPEN || Instant::now() >= deadline {
                                break false;
                            }
                            match acknowledgements.recv_timeout(Duration::from_millis(5)) {
                                Ok((generation, accept)) if generation == id => break accept,
                                Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                                Err(_) => break false,
                            }
                        }
                    } else {
                        false
                    };
                    // This gate is the cancellation boundary for durable changes.
                    let commit = accepted
                        && Instant::now() < deadline
                        && gate
                            .compare_exchange(OPEN, COMMITTING, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok();
                    if !commit {
                        app.disconnect(&mut context);
                    }
                    let finish = if begun.is_ok() {
                        context.finish_apdu(commit)
                    } else {
                        Ok(())
                    };
                    let (mut status, mut reply) =
                        result.unwrap_or((0x6985, Zeroizing::new(Vec::new())));
                    if !commit || finish.is_err() {
                        if commit {
                            app.disconnect(&mut context);
                        }
                        reply.zeroize();
                        reply.clear();
                        status = finish.err().unwrap_or_else(|| {
                            begun.err().unwrap_or(if valid { 0x6985 } else { status })
                        });
                    }
                    gate.store(DONE, Ordering::Release);
                    if events_tx
                        .send(Event::Finished {
                            id,
                            bytes: reply,
                            status,
                            faulted: finish.is_err(),
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                app.disconnect(&mut context);
            })?;
        Ok(Self {
            commands,
            events,
            decisions,
            thread: Some(thread),
            pending: None,
            next_id: 1,
            timeout,
            response: [0; S],
            poisoned: false,
        })
    }
    fn cancel(&mut self) {
        self.response.zeroize();
        if let Some(pending) = &mut self.pending {
            pending.cancelled = true;
            let _ =
                pending
                    .gate
                    .compare_exchange(OPEN, ABORTED, Ordering::AcqRel, Ordering::Acquire);
            let _ = self.decisions.try_send((pending.id, false));
        }
        if self.commands.try_send(Command::Disconnect).is_err() {
            // A previously queued disconnect already clears the same idle session.
        }
    }
    fn receive<'a>(&'a mut self, deliver: bool) -> Option<ApduReply<'a>> {
        loop {
            let pending = self.pending.as_ref()?;
            match self.events.try_recv() {
                Ok(Event::Prepared(id)) if id == pending.id => {
                    let accepted = !pending.cancelled && Instant::now() < pending.deadline;
                    if self.decisions.try_send((id, accepted)).is_err() && accepted {
                        self.poisoned = true;
                        self.cancel();
                    }
                }
                Ok(Event::Finished {
                    id,
                    bytes,
                    status,
                    faulted,
                }) if id == pending.id => {
                    let cancelled = pending.cancelled;
                    self.pending = None;
                    self.poisoned |= faulted;
                    self.response.zeroize();
                    if deliver && !cancelled {
                        self.response[..bytes.len()].copy_from_slice(&bytes);
                        return Some(ApduReply {
                            data: &self.response[..bytes.len()],
                            status_word: status,
                        });
                    }
                    return None;
                }
                Ok(_) => {
                    self.poisoned = true;
                    self.cancel();
                }
                Err(mpsc::TryRecvError::Empty) => return None,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.poisoned = true;
                    self.pending = None;
                    self.response.zeroize();
                    return deliver.then_some(ApduReply {
                        data: &[],
                        status_word: 0x6581,
                    });
                }
            }
        }
    }
}
fn empty(status_word: u16) -> ApduOutcome<'static> {
    ApduOutcome::Reply(ApduReply {
        data: &[],
        status_word,
    })
}
impl<const R: usize, const S: usize> ApduHandler<()> for HostApduWorker<R, S> {
    fn handle_apdu<'a>(&'a mut self, _: &mut (), bytes: &[u8]) -> ApduOutcome<'a> {
        if self.poisoned {
            return empty(0x6581);
        }
        if self.pending.is_some() {
            return empty(0x6985);
        }
        if bytes.len() < 4 || bytes.len() > R {
            return empty(0x6700);
        }
        let Some(next_id) = self.next_id.checked_add(1) else {
            self.poisoned = true;
            return empty(0x6581);
        };
        let Some(deadline) = Instant::now().checked_add(self.timeout) else {
            return empty(0x6581);
        };
        self.response.zeroize();
        let gate = Arc::new(AtomicU8::new(OPEN));
        let id = self.next_id;
        match self.commands.try_send(Command::Execute {
            id,
            bytes: Zeroizing::new(bytes.to_vec()),
            gate: gate.clone(),
            deadline,
        }) {
            Ok(()) => {
                self.next_id = next_id;
                self.pending = Some(Pending {
                    id,
                    gate,
                    deadline,
                    cancelled: false,
                });
                ApduOutcome::Deferred
            }
            Err(mpsc::TrySendError::Full(_)) => empty(0x6985),
            Err(_) => {
                self.poisoned = true;
                empty(0x6581)
            }
        }
    }
    fn poll_deferred<'a>(&'a mut self, _: &mut ()) -> Option<ApduReply<'a>> {
        self.receive(true)
    }
    fn poll_cancel(&mut self, _: &mut ()) {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.cancelled)
        {
            let _ = self.receive(false);
        }
    }
    fn owns_pending(&self, _: &()) -> bool {
        self.pending.is_some()
    }
    fn disconnect(&mut self, _: &mut ()) {
        self.cancel();
    }
    fn cancel_exchange(&mut self, _: &mut ()) {
        self.cancel();
    }
}
impl<const R: usize, const S: usize> Drop for HostApduWorker<R, S> {
    fn drop(&mut self) {
        self.cancel();
        // Two event slots bound prepared+finished, so shutdown need not consume a response.
        let _ = self.commands.send(Command::Stop);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self.response.zeroize();
    }
}
