
use crate::ctaphid::{
    key_store::CancellationContext,
    pin_uv_auth::TokenTransport,
    trusted::{TRUSTED_REQUEST_MAX, TRUSTED_RESPONSE_MAX, TrustedBackend, TrustedResult},
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone)]
pub struct WorkerCancellation(Arc<AtomicBool>);
impl WorkerCancellation {
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }
}
impl Default for WorkerCancellation {
    fn default() -> Self {
        Self::new()
    }
}
impl CancellationContext for WorkerCancellation {
    fn cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}
enum Command {
    Request {
        bytes: Zeroizing<Vec<u8>>,
        u2f: bool,
        transport: Option<TokenTransport>,
    },
    Stop,
}
struct Completion {
    bytes: Zeroizing<Vec<u8>>,
    valid: bool,
}

pub struct HostWorker {
    commands: SyncSender<Command>,
    results: Receiver<Completion>,
    decisions: SyncSender<bool>,
    cancellation: WorkerCancellation,
    phase: Arc<AtomicU8>,
    poisoned: Arc<AtomicBool>,
    response: [u8; TRUSTED_RESPONSE_MAX],
    thread: Option<JoinHandle<()>>,
    timeout: Duration,
    deadline: Option<Instant>,
    transport: Option<TokenTransport>,
}
impl HostWorker {
    pub fn spawn<T: TrustedBackend + Send + 'static>(
        mut backend: T,
        cancellation: WorkerCancellation,
        timeout: Duration,
    ) -> std::io::Result<Self> {
        if timeout.is_zero() {
            return Err(std::io::Error::other("zero worker deadline"));
        }
        let (commands, requests) = mpsc::sync_channel(1);
        let (results_tx, results) = mpsc::sync_channel(1);
        let (decisions, acknowledgements) = mpsc::sync_channel(1);
        let phase = Arc::new(AtomicU8::new(0));
        let poisoned = Arc::new(AtomicBool::new(false));
        let cancel = cancellation.clone();
        let state = phase.clone();
        let failed = poisoned.clone();
        let thread = thread::Builder::new()
            .name("manekey-trusted".into())
            .spawn(move || {
                while let Ok(command) = requests.recv() {
                    let Command::Request {
                        bytes,
                        u2f,
                        transport,
                    } = command
                    else {
                        break;
                    };
                    let deadline = Instant::now().checked_add(timeout);
                    if let Some(transport) = transport {
                        backend.set_token_transport(transport);
                    }
                    backend.begin_transaction();
                    let mut first = true;
                    let completion = loop {
                        if cancel.cancelled() || deadline.is_none_or(|d| Instant::now() >= d) {
                            cancel.0.store(true, Ordering::Release);
                            backend.cancel();
                            break Completion {
                                bytes: Zeroizing::new(vec![0x2d]),
                                valid: false,
                            };
                        }
                        state.store(1, Ordering::Release);
                        let result = if first {
                            first = false;
                            Some(if u2f {
                                backend.submit_u2f(&bytes)
                            } else {
                                backend.submit_cbor(&bytes)
                            })
                        } else {
                            backend.poll()
                        };
                        match result {
                            Some(TrustedResult::Response(response)) => {
                                if response.len() > TRUSTED_RESPONSE_MAX {
                                    break Completion {
                                        bytes: Zeroizing::new(vec![0x27]),
                                        valid: false,
                                    };
                                }
                                break Completion {
                                    bytes: Zeroizing::new(response.to_vec()),
                                    valid: true,
                                };
                            }
                            Some(TrustedResult::InvalidRequest | TrustedResult::Busy) => {
                                break Completion {
                                    bytes: Zeroizing::new(vec![0x27]),
                                    valid: false,
                                };
                            }
                            _ => {
                                state.store(2, Ordering::Release);
                                thread::sleep(Duration::from_millis(10));
                            }
                        }
                    };
                    let valid = completion.valid;
                    let successful = if u2f {
                        completion.bytes.ends_with(&[0x90, 0])
                    } else {
                        completion.bytes.first() == Some(&0)
                    };
                    if results_tx.send(completion).is_err() {
                        backend.finish_transaction(false);
                        break;
                    }
                    // The worker retains rollback metadata until this generation is consumed.
                    let commit = loop {
                        match acknowledgements.recv_timeout(Duration::from_millis(10)) {
                            Ok(accepted) => {
                                break accepted
                                    && valid
                                    && !cancel.cancelled()
                                    && deadline.is_some_and(|d| Instant::now() < d);
                            }
                            Err(mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(_) => break false,
                        }
                    };
                    if !backend.finish_transaction(commit && successful) {
                        failed.store(true, Ordering::Release);
                    }
                    state.store(0, Ordering::Release);
                }
                backend.cancel();
            })?;
        Ok(Self {
            commands,
            results,
            decisions,
            cancellation,
            phase,
            poisoned,
            response: [0; TRUSTED_RESPONSE_MAX],
            thread: Some(thread),
            timeout,
            deadline: None,
            transport: None,
        })
    }
    fn submit(&mut self, request: &[u8], u2f: bool) -> TrustedResult<'_> {
        if request.is_empty()
            || request.len() > TRUSTED_REQUEST_MAX
            || self.poisoned.load(Ordering::Acquire)
        {
            return TrustedResult::InvalidRequest;
        }
        if self
            .phase
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return TrustedResult::Busy;
        }
        self.response.zeroize();
        self.cancellation.0.store(false, Ordering::Release);
        self.deadline = Instant::now().checked_add(self.timeout);
        if self
            .commands
            .try_send(Command::Request {
                bytes: Zeroizing::new(request.to_vec()),
                u2f,
                transport: self.transport,
            })
            .is_err()
        {
            self.phase.store(0, Ordering::Release);
            return TrustedResult::InvalidRequest;
        }
        TrustedResult::UserPresencePending
    }
}
impl TrustedBackend for HostWorker {
    fn set_token_transport(&mut self, transport: TokenTransport) {
        self.transport = Some(transport);
    }

    fn is_processing(&self) -> bool {
        self.phase.load(Ordering::Acquire) == 1
    }
    fn submit_cbor<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        self.submit(request, false)
    }
    fn submit_u2f<'a>(&'a mut self, request: &[u8]) -> TrustedResult<'a> {
        self.submit(request, true)
    }
    fn poll<'a>(&'a mut self) -> Option<TrustedResult<'a>> {
        match self.results.try_recv() {
            Ok(result) => {
                let expired = self.deadline.is_none_or(|d| Instant::now() >= d);
                let accepted = result.valid
                    && !self.cancellation.cancelled()
                    && self.deadline.is_some_and(|d| Instant::now() < d)
                    && result.bytes.len() <= self.response.len();
                let _ = self.decisions.try_send(accepted);
                self.response.zeroize();
                if accepted {
                    self.response[..result.bytes.len()].copy_from_slice(&result.bytes);
                } else {
                    self.response[0] = if expired {
                        0x05
                    } else if self.cancellation.cancelled() {
                        0x2d
                    } else {
                        result.bytes.first().copied().unwrap_or(0x27)
                    };
                }
                Some(TrustedResult::Response(
                    &self.response[..if accepted { result.bytes.len() } else { 1 }],
                ))
            }
            Err(mpsc::TryRecvError::Empty) if self.is_busy() => {
                Some(TrustedResult::UserPresencePending)
            }
            _ => None,
        }
    }
    fn cancel(&mut self) -> bool {
        if !self.is_busy() {
            return false;
        }
        self.cancellation.0.store(true, Ordering::Release);
        true
    }
    fn is_busy(&self) -> bool {
        self.phase.load(Ordering::Acquire) != 0
    }
}
impl Drop for HostWorker {
    fn drop(&mut self) {
        self.cancellation.0.store(true, Ordering::Release);
        let _ = self.decisions.try_send(false);
        let _ = self.commands.send(Command::Stop);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self.response.zeroize();
    }
}
