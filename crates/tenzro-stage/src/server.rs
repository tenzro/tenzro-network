//! The stage server: one layer range of one model, served to admitted
//! callers.
//!
//! The server owns a pool of runners of the same range. A session takes one
//! runner for its whole life, so a pool of one serves one session at a time
//! (`Busy` for the next) and a pool of `n` serves `n`. A session belongs to
//! the caller that opened it; another caller cannot use or close it. A
//! session idle longer than the TTL gives its runner back when another
//! session needs one.
//!
//! Runner calls are blocking and run on the blocking pool under the call
//! timeout. A call that times out frees its session and the runner once the
//! stuck call returns.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use iroh::EndpointId;
use iroh::protocol::ProtocolHandler;
use parking_lot::Mutex;
use tenzro_iroh::limits::AdmissionLimits;
use tenzro_iroh::request::{Reply as HttpReply, RequestHandler, RequestProtocol};

use crate::error::StageError;
use crate::policy::CallerPolicy;
use crate::runner::{StageInfo, StageRunner};
use crate::wire::{
    ENVELOPE_BYTES, ErrorCode, ForwardItem, Input, Reply, Request, ResultItem, SessionId, Want,
    bytes_to_f32s, commitment, decode, encode, f32s_to_bytes,
};

/// Status of a reply whose body is a [`Reply`].
pub const STATUS_OK: u16 = 200;
/// Status of a refused caller.
pub const STATUS_REFUSED: u16 = 403;

/// Limits of a stage server.
#[derive(Debug, Clone, Copy)]
pub struct StageLimits {
    /// Most tokens in one forward chunk.
    pub max_chunk_tokens: u32,
    /// Longest one runner call may take.
    pub call_timeout: Duration,
    /// How long a session may sit unused before its runner can be taken.
    pub idle_ttl: Duration,
}

impl Default for StageLimits {
    fn default() -> Self {
        Self {
            max_chunk_tokens: 512,
            call_timeout: Duration::from_secs(120),
            idle_ttl: Duration::from_secs(600),
        }
    }
}

struct SlotState {
    runner: Box<dyn StageRunner>,
    session: Option<SessionId>,
    owner: String,
    pos: u32,
    ctx: u32,
    last_used: Instant,
}

impl SlotState {
    fn release(&mut self) {
        self.session = None;
        self.owner.clear();
        self.pos = 0;
    }
}

type Slot = Arc<Mutex<SlotState>>;

/// Frees the session's runner as soon as whatever holds it lets go.
fn release_later(slot: &Slot, session_id: SessionId) {
    let s = slot.clone();
    drop(tokio::task::spawn_blocking(move || {
        let mut st = s.lock();
        if st.session == Some(session_id) {
            st.release();
        }
    }));
}

fn fail(code: ErrorCode, message: impl Into<String>) -> Reply {
    Reply::Error {
        code,
        message: message.into(),
    }
}

/// Serves one layer range through a pool of runners.
pub struct StageServer {
    info: StageInfo,
    slots: Vec<Slot>,
    index: Mutex<HashMap<SessionId, usize>>,
    policy: Arc<dyn CallerPolicy>,
    limits: StageLimits,
}

impl fmt::Debug for StageServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StageServer")
            .field("model", &self.info.model_id)
            .field("layers", &(self.info.layer_lo..self.info.layer_hi))
            .field("runners", &self.slots.len())
            .finish_non_exhaustive()
    }
}

impl StageServer {
    /// A server over `runners`, which must all describe the same range of
    /// the same model.
    pub fn new(
        runners: Vec<Box<dyn StageRunner>>,
        policy: Arc<dyn CallerPolicy>,
        limits: StageLimits,
    ) -> Result<Self, StageError> {
        let Some(first) = runners.first() else {
            return Err(StageError::Config("a stage server needs a runner".into()));
        };
        let info = first.info();
        if info.layer_lo >= info.layer_hi || info.hidden_dim == 0 || limits.max_chunk_tokens == 0 {
            return Err(StageError::Config("empty layer range or limits".into()));
        }
        if runners.iter().any(|r| r.info() != info) {
            return Err(StageError::Config(
                "runners of one server must describe the same range".into(),
            ));
        }
        let slots = runners
            .into_iter()
            .map(|runner| {
                Arc::new(Mutex::new(SlotState {
                    runner,
                    session: None,
                    owner: String::new(),
                    pos: 0,
                    ctx: 0,
                    last_used: Instant::now(),
                }))
            })
            .collect();
        Ok(Self {
            info,
            slots,
            index: Mutex::new(HashMap::new()),
            policy,
            limits,
        })
    }

    /// What this server serves.
    pub fn info(&self) -> &StageInfo {
        &self.info
    }

    /// Sessions this server can hold at once.
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// The largest request the server reads.
    pub fn max_request_bytes(&self) -> usize {
        self.limits.max_chunk_tokens as usize * self.info.hidden_dim as usize * 4 + ENVELOPE_BYTES
    }

    /// The largest reply the server writes.
    pub fn max_reply_bytes(&self) -> usize {
        let hidden = self.limits.max_chunk_tokens as usize * self.info.hidden_dim as usize * 4;
        hidden.max(self.info.vocab as usize * 4) + ENVELOPE_BYTES
    }

    /// Answers one encoded request from `caller` with an encoded [`Reply`].
    /// The caller must already have been admitted.
    pub async fn handle(&self, caller: &str, request: &[u8]) -> Vec<u8> {
        let reply = self.dispatch(caller, request).await;
        encode(&reply, self.max_reply_bytes()).unwrap_or_else(|e| {
            encode(&fail(ErrorCode::TooLarge, e.to_string()), ENVELOPE_BYTES).unwrap_or_default()
        })
    }

    /// Whether `caller` is admitted.
    pub fn admits(&self, caller: &str) -> bool {
        self.policy.admits(caller)
    }

    /// The `iroh` protocol serving this server's ALPN.
    pub fn protocol(self: &Arc<Self>, admission: AdmissionLimits) -> impl ProtocolHandler + Clone {
        RequestProtocol::new("stage", self.clone(), self.max_request_bytes(), admission)
    }

    async fn dispatch(&self, caller: &str, bytes: &[u8]) -> Reply {
        if bytes.len() > self.max_request_bytes() {
            return fail(ErrorCode::TooLarge, "request above the limit");
        }
        let request: Request = match decode(bytes, self.max_request_bytes()) {
            Ok(r) => r,
            Err(e) => return fail(ErrorCode::BadRequest, e.to_string()),
        };
        match request {
            Request::Open {
                session_id,
                model_id,
                layer_lo,
                layer_hi,
                ctx,
            } => {
                self.open(caller, session_id, &model_id, layer_lo, layer_hi, ctx)
                    .await
            }
            Request::Forward { items } => self.forward(caller, items).await,
            Request::Rewind { session_id, pos } => {
                let done = self
                    .on_session(caller, session_id, move |st| {
                        st.runner
                            .rewind(pos)
                            .map_err(|e| fail(ErrorCode::Runner, e.to_string()))?;
                        st.pos = st.pos.min(pos);
                        Ok(())
                    })
                    .await;
                done.map_or_else(|e| e, |()| Reply::Done)
            }
            Request::Reset { session_id } => {
                let done = self
                    .on_session(caller, session_id, |st| {
                        st.runner
                            .reset()
                            .map_err(|e| fail(ErrorCode::Runner, e.to_string()))?;
                        st.pos = 0;
                        Ok(())
                    })
                    .await;
                done.map_or_else(|e| e, |()| Reply::Done)
            }
            Request::Close { session_id } => {
                let done = self
                    .on_session(caller, session_id, |st| {
                        // Reset first so the next session starts clean even
                        // if its Open is the one to find the runner idle.
                        let _ = st.runner.reset();
                        st.release();
                        Ok(())
                    })
                    .await;
                if done.is_ok() {
                    self.index.lock().remove(&session_id);
                }
                done.map_or_else(|e| e, |()| Reply::Done)
            }
        }
    }

    async fn open(
        &self,
        caller: &str,
        session_id: SessionId,
        model_id: &str,
        layer_lo: u32,
        layer_hi: u32,
        ctx: u32,
    ) -> Reply {
        if model_id != self.info.model_id {
            return fail(ErrorCode::WrongModel, "this stage serves another model");
        }
        if layer_lo != self.info.layer_lo || layer_hi != self.info.layer_hi {
            return fail(ErrorCode::WrongRange, "this stage serves another range");
        }
        if ctx == 0 || ctx > self.info.ctx_max {
            return fail(ErrorCode::BadRequest, "context length out of range");
        }
        // A session id that is already open is a reopen by its owner (the
        // coordinator rebuilding it) and takes the same runner.
        let existing = self.index.lock().get(&session_id).copied();
        let claimed = match existing {
            Some(i) => {
                let mut st = match self.slots[i].try_lock() {
                    Some(st) => st,
                    None => return fail(ErrorCode::Busy, "the session's runner is busy"),
                };
                if st.owner != caller {
                    return fail(ErrorCode::BadRequest, "session id in use");
                }
                st.pos = 0;
                st.ctx = ctx;
                st.last_used = Instant::now();
                Some(i)
            }
            None => self.claim(caller, session_id, ctx),
        };
        let Some(i) = claimed else {
            return fail(
                ErrorCode::Busy,
                "every runner of this stage serves a session",
            );
        };
        let slot = self.slots[i].clone();
        let reset = self
            .blocking(&slot, session_id, |st| {
                st.runner
                    .reset()
                    .map_err(|e| fail(ErrorCode::Runner, e.to_string()))
            })
            .await;
        match reset {
            Ok(()) => Reply::Opened {
                info: self.info.clone(),
            },
            Err(e) => {
                self.index.lock().remove(&session_id);
                release_later(&slot, session_id);
                e
            }
        }
    }

    /// Takes a free runner (or one whose session sat idle past the TTL).
    fn claim(&self, caller: &str, session_id: SessionId, ctx: u32) -> Option<usize> {
        let mut index = self.index.lock();
        for (i, slot) in self.slots.iter().enumerate() {
            let Some(mut st) = slot.try_lock() else {
                continue;
            };
            let idle = st
                .session
                .is_some_and(|_| st.last_used.elapsed() > self.limits.idle_ttl);
            if st.session.is_none() || idle {
                if let Some(old) = st.session {
                    index.remove(&old);
                }
                st.session = Some(session_id);
                st.owner = caller.to_string();
                st.pos = 0;
                st.ctx = ctx;
                st.last_used = Instant::now();
                index.insert(session_id, i);
                return Some(i);
            }
        }
        None
    }

    /// Runs `f` on the runner of `session_id` if `caller` owns it.
    async fn on_session<T: Send + 'static>(
        &self,
        caller: &str,
        session_id: SessionId,
        f: impl FnOnce(&mut SlotState) -> Result<T, Reply> + Send + 'static,
    ) -> Result<T, Reply> {
        let slot = {
            let index = self.index.lock();
            index.get(&session_id).map(|&i| self.slots[i].clone())
        };
        let Some(slot) = slot else {
            return Err(fail(ErrorCode::UnknownSession, "no such session"));
        };
        let caller = caller.to_string();
        self.blocking(&slot, session_id, move |st| {
            if st.session != Some(session_id) || st.owner != caller {
                return Err(fail(ErrorCode::UnknownSession, "no such session"));
            }
            st.last_used = Instant::now();
            f(st)
        })
        .await
    }

    /// Runs `f` on the blocking pool under the call timeout. A timeout frees
    /// the session once the stuck call lets go of the runner.
    async fn blocking<T: Send + 'static>(
        &self,
        slot: &Slot,
        session_id: SessionId,
        f: impl FnOnce(&mut SlotState) -> Result<T, Reply> + Send + 'static,
    ) -> Result<T, Reply> {
        let s = slot.clone();
        let task = tokio::task::spawn_blocking(move || {
            let mut st = s.lock();
            f(&mut st)
        });
        match tokio::time::timeout(self.limits.call_timeout, task).await {
            Ok(Ok(result)) => result,
            Ok(Err(e)) => Err(fail(ErrorCode::Runner, format!("runner task: {e}"))),
            Err(_) => {
                self.index.lock().remove(&session_id);
                release_later(slot, session_id);
                Err(fail(ErrorCode::Timeout, "the runner call timed out"))
            }
        }
    }

    async fn forward(&self, caller: &str, items: Vec<ForwardItem>) -> Reply {
        let mut items = items;
        if items.len() != 1 {
            return fail(
                ErrorCode::Unsupported,
                "a forward call carries exactly one item",
            );
        }
        let item = items.remove(0);
        let info = &self.info;
        let dim = info.hidden_dim as usize;
        let n = item.n_tokens as usize;
        if n == 0 || item.n_tokens > self.limits.max_chunk_tokens {
            return fail(ErrorCode::TooLarge, "chunk size out of range");
        }
        let hidden_in = match (&item.input, info.has_embed) {
            (Input::Tokens(t), true) if t.len() == n => None,
            (Input::Hidden(b), false) if b.len() == n * dim * 4 => match bytes_to_f32s(b) {
                Some(h) => Some(h),
                None => return fail(ErrorCode::BadRequest, "hidden bytes"),
            },
            _ => {
                return fail(
                    ErrorCode::BadRequest,
                    "input does not fit this stage (tokens for the first stage, hidden states for the others, n_tokens rows)",
                );
            }
        };
        if item.want == Want::Logits && !info.has_head {
            return fail(ErrorCode::BadRequest, "this stage has no output head");
        }
        let tokens = match item.input {
            Input::Tokens(t) => t,
            Input::Hidden(_) => Vec::new(),
        };
        let (pos0, want, chunk_id) = (item.pos0, item.want, item.chunk_id);
        let model = info.model_id.clone();
        let (lo, hi) = (info.layer_lo, info.layer_hi);
        let (vocab, n_tokens) = (info.vocab as usize, item.n_tokens);
        let result = self
            .on_session(caller, item.session_id, move |st| {
                if pos0 != st.pos {
                    return Err(fail(
                        ErrorCode::PositionMismatch,
                        format!("expected position {}, got {pos0}", st.pos),
                    ));
                }
                if u64::from(pos0) + u64::from(n_tokens) > u64::from(st.ctx) {
                    return Err(fail(ErrorCode::TooLarge, "past the session's context"));
                }
                let started = Instant::now();
                let runner_err =
                    |e: crate::runner::RunnerError| fail(ErrorCode::Runner, e.to_string());
                let input = match hidden_in {
                    Some(h) => h,
                    None => st.runner.embed(&tokens).map_err(runner_err)?,
                };
                let out = st.runner.forward(pos0, &input).map_err(runner_err)?;
                if out.len() != n * dim {
                    return Err(fail(ErrorCode::Runner, "runner returned the wrong shape"));
                }
                let hidden = f32s_to_bytes(&out);
                let logits = if want == Want::Logits {
                    let row = &out[(n - 1) * dim..];
                    let l = st.runner.logits(row).map_err(runner_err)?;
                    if l.len() != vocab {
                        return Err(fail(
                            ErrorCode::Runner,
                            "runner returned the wrong vocabulary",
                        ));
                    }
                    f32s_to_bytes(&l)
                } else {
                    Vec::new()
                };
                st.pos += n_tokens;
                let commit = commitment(&model, lo, hi, pos0, n_tokens, &hidden, &logits);
                let payload = match want {
                    Want::Hidden => hidden,
                    Want::Logits => logits,
                    Want::Nothing => Vec::new(),
                };
                Ok(ResultItem {
                    chunk_id,
                    payload,
                    kind: want,
                    commitment: commit,
                    compute_us: started.elapsed().as_micros() as u64,
                })
            })
            .await;
        match result {
            Ok(item) => Reply::Results { items: vec![item] },
            Err(e) => e,
        }
    }
}

#[async_trait]
impl RequestHandler for StageServer {
    async fn handle(&self, remote: EndpointId, request: Bytes) -> HttpReply {
        let caller = remote.to_string();
        if !self.admits(&caller) {
            tracing::warn!(target: "tenzro_stage", %caller, "stage call refused");
            return HttpReply::full(STATUS_REFUSED, Bytes::new());
        }
        HttpReply::full(STATUS_OK, self.handle(&caller, &request).await)
    }
}
