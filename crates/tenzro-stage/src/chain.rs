//! The chain coordinator: runs generations through an ordered list of
//! stages.
//!
//! The coordinator sits in the middle of a star: it sends every chunk to
//! stage 0, takes the hidden states that come back, sends them to stage 1,
//! and so on; the last stage returns logits, which the coordinator hands to
//! the caller's [`Sampler`]. (A token therefore costs `2 x stages` one-way
//! hops. Stages forwarding to one another would cost `stages + 1`; the
//! message set leaves room for it and the coordinator is where the receipts
//! and the replay state live anyway.)
//!
//! Prefill is chunked and pipelined: while stage 1 works on chunk `k`,
//! stage 0 already works on chunk `k + 1`. Decode feeds one token through all
//! stages. Many sessions run at once over the same links, which keeps every
//! stage busy.
//!
//! Failure: a stage that errors, times out, or answers nonsense is marked
//! dead for the chain and replaced by the next candidate of its slot. The
//! session is then rebuilt by FULL REPLAY: every stage of the session is
//! reset (or opened, on the replacement) and the whole token prefix
//! (prompt and the tokens generated so far) is run through the chain again
//! as a prefill whose logits nobody needs; then the interrupted step is
//! repeated. This is the simplest correct recovery: it needs no saved
//! activations, relies only on the determinism of the stages, and costs one
//! prefill of the prefix. A later version can keep the hidden states that
//! entered the failed slot and re-run that stage alone.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use futures::future::BoxFuture;
use futures::{FutureExt, StreamExt};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::error::StageError;
use crate::link::StageLink;
use crate::runner::StageInfo;
use crate::wire::{
    ErrorCode, ForwardItem, Input, Reply, Request, ResultItem, SessionId, Want, bytes_to_f32s,
    commitment,
};

/// Domain tag of [`chain_digest`].
pub const CHAIN_DOMAIN: &[u8] = b"tenzro/stage/chain/1";

/// One stage of the chain: its layers and the nodes that can serve them,
/// the preferred first.
pub struct SlotSpec {
    /// First layer.
    pub layer_lo: u32,
    /// One past the last layer.
    pub layer_hi: u32,
    /// Links to the nodes serving the range.
    pub candidates: Vec<Arc<dyn StageLink>>,
}

/// How a chain behaves.
#[derive(Debug, Clone)]
pub struct ChainConfig {
    /// The model.
    pub model_id: String,
    /// Context length every session asks for.
    pub ctx: u32,
    /// Tokens per prefill chunk.
    pub prefill_chunk_tokens: u32,
    /// Longest one call to a stage may take.
    pub call_timeout: Duration,
    /// How long to wait for a stage that answers `Busy`.
    pub open_deadline: Duration,
    /// Failures one session survives.
    pub max_recoveries: u32,
    /// Sessions run at once by [`Chain::generate_many`].
    pub max_sessions: usize,
}

impl ChainConfig {
    /// The defaults for `model_id` and a context of `ctx` tokens.
    pub fn new(model_id: impl Into<String>, ctx: u32) -> Self {
        Self {
            model_id: model_id.into(),
            ctx,
            prefill_chunk_tokens: 256,
            call_timeout: Duration::from_secs(60),
            open_deadline: Duration::from_secs(30),
            max_recoveries: 3,
            max_sessions: 8,
        }
    }
}

/// Picks the next token from the logits of the last position.
pub trait Sampler: Send {
    /// The next token id.
    fn sample(&mut self, logits: &[f32]) -> u32;
}

impl<F: FnMut(&[f32]) -> u32 + Send> Sampler for F {
    fn sample(&mut self, logits: &[f32]) -> u32 {
        self(logits)
    }
}

/// When a generation ends.
#[derive(Debug, Clone)]
pub struct GenParams {
    /// Most tokens to generate.
    pub max_new_tokens: u32,
    /// Tokens that end the generation (the token itself is returned).
    pub stop_tokens: Vec<u32>,
}

/// One generation to run among several.
pub struct Job {
    /// The prompt's token ids.
    pub prompt: Vec<u32>,
    /// When to stop.
    pub params: GenParams,
    /// Picks the tokens.
    pub sampler: Box<dyn Sampler>,
}

/// What a stage committed to for one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainEntry {
    /// The stage's index in the chain.
    pub slot: u32,
    /// The node that answered.
    pub endpoint: String,
    /// Position of the first token of the call.
    pub pos0: u32,
    /// Tokens in the call.
    pub n_tokens: u32,
    /// The stage's commitment.
    pub commitment: [u8; 32],
}

/// Which phase a call belonged to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Part of the prompt (or of a replay).
    Prefill,
    /// One generated token.
    Decode,
}

/// Timing of one call to one stage.
#[derive(Debug, Clone)]
pub struct HopTiming {
    /// The stage's index in the chain.
    pub slot: u32,
    /// Prefill or decode.
    pub phase: Phase,
    /// Tokens in the call.
    pub n_tokens: u32,
    /// Time from sending to the reply, as the coordinator saw it.
    pub round_trip: Duration,
    /// Time the stage says it computed.
    pub compute: Duration,
}

/// A stage that was replaced during a generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacement {
    /// The stage's index in the chain.
    pub slot: u32,
    /// The node that failed.
    pub failed: String,
}

/// The result of a generation.
#[derive(Debug, Clone)]
pub struct Generation {
    /// The generated tokens (the stop token included).
    pub tokens: Vec<u32>,
    /// The commitments of the stages in call order (by chunk, then stage),
    /// of the pass that produced the final state: after a replay it is the
    /// replay's entries and the later calls.
    pub chain: Vec<ChainEntry>,
    /// [`chain_digest`] of `chain`: one value for a receipt to carry.
    pub chain_digest: [u8; 32],
    /// Every call's timing, including those of failed passes' successes.
    pub hops: Vec<HopTiming>,
    /// Time to the first token.
    pub time_to_first_token: Duration,
    /// Time for the whole generation.
    pub total: Duration,
    /// Stages replaced on the way.
    pub replaced: Vec<Replacement>,
}

impl Generation {
    /// Calls, total round trip and total compute per stage.
    pub fn per_stage(&self, n_slots: usize) -> Vec<(u64, Duration, Duration)> {
        let mut out = vec![(0u64, Duration::ZERO, Duration::ZERO); n_slots];
        for h in &self.hops {
            let s = &mut out[h.slot as usize];
            s.0 += 1;
            s.1 += h.round_trip;
            s.2 += h.compute;
        }
        out
    }
}

/// One value standing for a chain of commitments, for a receipt. The
/// endpoints are not part of it: the same computation gives the same digest
/// wherever it ran.
pub fn chain_digest(entries: &[ChainEntry]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CHAIN_DOMAIN);
    h.update((entries.len() as u64).to_le_bytes());
    for e in entries {
        h.update(e.slot.to_le_bytes());
        h.update(e.pos0.to_le_bytes());
        h.update(e.n_tokens.to_le_bytes());
        h.update(e.commitment);
    }
    h.finalize().into()
}

struct Candidate {
    link: Arc<dyn StageLink>,
    dead: AtomicBool,
}

struct Slot {
    layer_lo: u32,
    layer_hi: u32,
    candidates: Vec<Candidate>,
}

/// A chain of stages ready to run generations.
pub struct Chain {
    cfg: ChainConfig,
    slots: Vec<Slot>,
}

struct Session {
    id: SessionId,
    picks: Vec<usize>,
    infos: Vec<StageInfo>,
    fed: Vec<u32>,
    chain: Vec<ChainEntry>,
    hops: Vec<HopTiming>,
    next_chunk: u64,
    recoveries: u32,
    replaced: Vec<Replacement>,
    /// Rows of hidden states fed to a segment session (no token ids).
    hidden_rows: usize,
}

struct SlotFailure {
    slot: usize,
    error: StageError,
}

struct Hidden {
    chunk: usize,
    payload: Vec<u8>,
}

impl Chain {
    /// A chain over `slots`, in order.
    pub fn new(cfg: ChainConfig, slots: Vec<SlotSpec>) -> Result<Self, StageError> {
        if slots.is_empty() {
            return Err(StageError::Config(
                "a chain needs at least one stage".into(),
            ));
        }
        if cfg.prefill_chunk_tokens == 0 || cfg.ctx == 0 {
            return Err(StageError::Config(
                "chunk size and context must be set".into(),
            ));
        }
        for (i, s) in slots.iter().enumerate() {
            if s.candidates.is_empty() || s.layer_lo >= s.layer_hi {
                return Err(StageError::Config(format!("stage {i} is empty")));
            }
            if i > 0 && slots[i - 1].layer_hi != s.layer_lo {
                return Err(StageError::Config(format!(
                    "stage {i} does not continue stage {}",
                    i - 1
                )));
            }
        }
        let slots = slots
            .into_iter()
            .map(|s| Slot {
                layer_lo: s.layer_lo,
                layer_hi: s.layer_hi,
                candidates: s
                    .candidates
                    .into_iter()
                    .map(|link| Candidate {
                        link,
                        dead: AtomicBool::new(false),
                    })
                    .collect(),
            })
            .collect();
        Ok(Self { cfg, slots })
    }

    /// Stages in the chain.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Whether the chain has no stages (never, once built).
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Candidates currently marked dead, as `(stage, label)`.
    pub fn dead(&self) -> Vec<(usize, String)> {
        let mut out = Vec::new();
        for (i, s) in self.slots.iter().enumerate() {
            for c in &s.candidates {
                if c.dead.load(Ordering::Relaxed) {
                    out.push((i, c.link.label()));
                }
            }
        }
        out
    }

    /// Gives every candidate another chance (a health check says they are
    /// back).
    pub fn revive_all(&self) {
        for s in &self.slots {
            for c in &s.candidates {
                c.dead.store(false, Ordering::Relaxed);
            }
        }
    }

    fn new_session(&self) -> Session {
        Session {
            id: rand::random(),
            picks: vec![0; self.slots.len()],
            infos: Vec::new(),
            fed: Vec::new(),
            chain: Vec::new(),
            hops: Vec::new(),
            next_chunk: 0,
            recoveries: 0,
            replaced: Vec::new(),
            hidden_rows: 0,
        }
    }

    /// Feeds one row of hidden states through a segment of stages `warmup +
    /// steps` times, each output the next input, one row per call (the shape
    /// of a decode step). The values are not a real continuation: this
    /// measures timing. Non-finite values end the run with an error. The
    /// first `warmup` steps are returned too, flagged by the caller's
    /// bookkeeping (see [`crate::bench`]).
    pub async fn decode_segment(
        &self,
        row: &[u8],
        total_steps: usize,
    ) -> Result<Vec<StepTiming>, StageError> {
        let mut sess = self.new_session();
        let result = async {
            self.open_all(&mut sess, true).await?;
            let dim = sess.infos[0].hidden_dim as usize;
            if row.len() != dim * 4 {
                return Err(StageError::Config("a decode row is one row of hidden states".into()));
            }
            let mut current = row.to_vec();
            let mut steps = Vec::with_capacity(total_steps);
            for i in 0..total_steps {
                let from = sess.hops.len();
                let started = Instant::now();
                let (_, out) = self
                    .run_feed(&mut sess, Feed::Hidden(&current), Phase::Decode, Want::Nothing, true)
                    .await
                    .map_err(|f| f.error)?;
                let round_trip = started.elapsed();
                let finite = bytes_to_f32s(&out).is_some_and(|v| v.iter().all(|x| x.is_finite()));
                if !finite {
                    return Err(StageError::Protocol(format!(
                        "non-finite values in the hidden state after step {i}; the measurement is void"
                    )));
                }
                let compute = sess.hops[from..].iter().map(|h| h.compute).sum();
                steps.push(StepTiming { round_trip, compute });
                current = out;
            }
            Ok(steps)
        }
        .await;
        self.close_all(&sess).await;
        result
    }

    /// Runs hidden states (`f32` little-endian rows of the model's width,
    /// entering the first stage of this chain) through the stages and returns
    /// the hidden states leaving the last one. For a chain that is a segment
    /// of a model: the first stage must not embed. There is no replay: a
    /// stage failure ends the run.
    pub async fn run_segment(&self, hidden: &[u8]) -> Result<SegmentRun, StageError> {
        let started = Instant::now();
        let mut sess = self.new_session();
        let result = async {
            self.open_all(&mut sess, true).await?;
            let dim = sess.infos[0].hidden_dim as usize;
            if hidden.is_empty() || !hidden.len().is_multiple_of(dim * 4) {
                return Err(StageError::Config("input is not whole rows".into()));
            }
            self.run_feed(
                &mut sess,
                Feed::Hidden(hidden),
                Phase::Prefill,
                Want::Nothing,
                true,
            )
            .await
            .map_err(|f| f.error)
        }
        .await;
        self.close_all(&sess).await;
        let (_, out) = result?;
        Ok(SegmentRun {
            hidden: out,
            chain_digest: chain_digest(&sess.chain),
            chain: std::mem::take(&mut sess.chain),
            hops: std::mem::take(&mut sess.hops),
            total: started.elapsed(),
        })
    }

    /// Runs `jobs` with at most `max_sessions` in flight; the results are in
    /// the order of the jobs.
    pub async fn generate_many(&self, jobs: Vec<Job>) -> Vec<Result<Generation, StageError>> {
        let width = self.cfg.max_sessions.max(1);
        let mut done: Vec<(usize, Result<Generation, StageError>)> =
            futures::stream::iter(jobs.into_iter().enumerate().map(|(i, mut job)| async move {
                let r = self
                    .generate(&job.prompt, &job.params, job.sampler.as_mut())
                    .await;
                (i, r)
            }))
            .buffer_unordered(width)
            .collect()
            .await;
        done.sort_by_key(|(i, _)| *i);
        done.into_iter().map(|(_, r)| r).collect()
    }

    /// Runs one generation: prefill of `prompt`, then one token at a time
    /// until a stop token or `max_new_tokens`.
    pub async fn generate(
        &self,
        prompt: &[u32],
        params: &GenParams,
        sampler: &mut dyn Sampler,
    ) -> Result<Generation, StageError> {
        if prompt.is_empty() || params.max_new_tokens == 0 {
            return Err(StageError::Config(
                "a generation needs a prompt and at least one new token".into(),
            ));
        }
        if prompt.len() as u64 + u64::from(params.max_new_tokens) > u64::from(self.cfg.ctx) {
            return Err(StageError::Config(
                "prompt and output exceed the context".into(),
            ));
        }
        let started = Instant::now();
        let mut sess = self.new_session();
        let result = async {
            self.open_all(&mut sess, false).await?;
            self.drive(&mut sess, prompt, params, sampler, started)
                .await
        }
        .await;
        self.close_all(&sess).await;
        result
    }

    async fn drive(
        &self,
        sess: &mut Session,
        prompt: &[u32],
        params: &GenParams,
        sampler: &mut dyn Sampler,
        started: Instant,
    ) -> Result<Generation, StageError> {
        let mut tokens = Vec::new();
        let mut next = {
            let logits = self
                .feed(sess, prompt, Phase::Prefill, Want::Logits)
                .await?;
            sampler.sample(&logits.ok_or_else(no_logits)?)
        };
        let ttft = started.elapsed();
        loop {
            tokens.push(next);
            if params.stop_tokens.contains(&next) || tokens.len() >= params.max_new_tokens as usize
            {
                break;
            }
            let logits = self
                .feed(sess, &[next], Phase::Decode, Want::Logits)
                .await?;
            next = sampler.sample(&logits.ok_or_else(no_logits)?);
        }
        let digest = chain_digest(&sess.chain);
        Ok(Generation {
            tokens,
            chain_digest: digest,
            chain: std::mem::take(&mut sess.chain),
            hops: std::mem::take(&mut sess.hops),
            time_to_first_token: ttft,
            total: started.elapsed(),
            replaced: std::mem::take(&mut sess.replaced),
        })
    }

    // ---- calls -------------------------------------------------------

    async fn rpc(&self, link: &Arc<dyn StageLink>, request: Request) -> Result<Reply, StageError> {
        let answer = tokio::time::timeout(self.cfg.call_timeout, link.call(&request))
            .await
            .map_err(|_| {
                StageError::Timeout(format!(
                    "{} did not answer within {} ms",
                    link.label(),
                    self.cfg.call_timeout.as_millis()
                ))
            })??;
        match answer {
            Reply::Error { code, message } => Err(StageError::Remote { code, message }),
            ok => Ok(ok),
        }
    }

    fn alive(&self, slot: usize) -> Option<usize> {
        self.slots[slot]
            .candidates
            .iter()
            .position(|c| !c.dead.load(Ordering::Relaxed))
    }

    fn mark_dead(&self, sess: &mut Session, slot: usize) {
        let c = &self.slots[slot].candidates[sess.picks[slot]];
        if !c.dead.swap(true, Ordering::Relaxed) {
            tracing::warn!(target: "tenzro_stage", slot, node = %c.link.label(), "stage marked dead");
        }
        sess.replaced.push(Replacement {
            slot: slot as u32,
            failed: c.link.label(),
        });
    }

    /// Opens the session on `candidate` of `slot`, waiting out `Busy`.
    async fn open_on(
        &self,
        sess: &Session,
        slot: usize,
        candidate: usize,
    ) -> Result<StageInfo, StageError> {
        let s = &self.slots[slot];
        let link = &s.candidates[candidate].link;
        let deadline = Instant::now() + self.cfg.open_deadline;
        loop {
            let req = Request::Open {
                session_id: sess.id,
                model_id: self.cfg.model_id.clone(),
                layer_lo: s.layer_lo,
                layer_hi: s.layer_hi,
                ctx: self.cfg.ctx,
            };
            match self.rpc(link, req).await {
                Ok(Reply::Opened { info }) => return Ok(info),
                Ok(_) => {
                    return Err(StageError::Protocol(
                        "open answered with another reply".into(),
                    ));
                }
                Err(StageError::Remote {
                    code: ErrorCode::Busy,
                    ..
                }) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Opens (or reopens) the session on the first living candidate of
    /// `slot`.
    async fn open_slot(&self, sess: &mut Session, slot: usize) -> Result<(), StageError> {
        loop {
            let Some(c) = self.alive(slot) else {
                return Err(StageError::NoReplica { slot });
            };
            match self.open_on(sess, slot, c).await {
                Ok(info) => {
                    sess.picks[slot] = c;
                    if sess.infos.len() <= slot {
                        sess.infos.resize(self.slots.len(), info.clone());
                    }
                    sess.infos[slot] = info;
                    return Ok(());
                }
                Err(e) if e.is_stage_failure() => {
                    sess.picks[slot] = c;
                    self.mark_dead(sess, slot);
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn open_all(&self, sess: &mut Session, segment: bool) -> Result<(), StageError> {
        for slot in 0..self.slots.len() {
            self.open_slot(sess, slot).await?;
        }
        // The replacements of a slot were told the same range and model, so
        // checking the shape once is enough.
        let first = &sess.infos[0];
        let last = &sess.infos[self.slots.len() - 1];
        if segment {
            if first.has_embed {
                return Err(StageError::Config(
                    "a segment takes hidden states, its first stage must not embed".into(),
                ));
            }
        } else if !first.has_embed || !last.has_head {
            return Err(StageError::Config(
                "the first stage must hold the embedding and the last the output head".into(),
            ));
        }
        if sess
            .infos
            .iter()
            .any(|i| i.hidden_dim != first.hidden_dim || i.model_id != self.cfg.model_id)
        {
            return Err(StageError::Config(
                "stages disagree on the model's shape".into(),
            ));
        }
        if sess.infos.iter().enumerate().any(|(i, info)| {
            (i > 0 && info.has_embed) || (i + 1 < self.slots.len() && info.has_head)
        }) {
            return Err(StageError::Config(
                "only the first stage embeds and only the last has a head".into(),
            ));
        }
        Ok(())
    }

    async fn close_all(&self, sess: &Session) {
        for (slot, s) in self.slots.iter().enumerate() {
            if let Some(&pick) = sess.picks.get(slot) {
                if s.candidates[pick].dead.load(Ordering::Relaxed) {
                    continue;
                }
                let _ = self
                    .rpc(
                        &s.candidates[pick].link,
                        Request::Close {
                            session_id: sess.id,
                        },
                    )
                    .await;
            }
        }
    }

    // ---- feeding and recovery -----------------------------------------

    /// Feeds `tokens` through the chain, recovering from stage failures.
    /// Returns the logits of the last position when `want` is `Logits`.
    async fn feed(
        &self,
        sess: &mut Session,
        tokens: &[u32],
        phase: Phase,
        want: Want,
    ) -> Result<Option<Vec<f32>>, StageError> {
        loop {
            match self.run_tokens(sess, tokens, phase, want).await {
                Ok(v) => return Ok(v),
                Err(f) => {
                    if !f.error.is_stage_failure() || sess.recoveries >= self.cfg.max_recoveries {
                        return Err(f.error);
                    }
                    sess.recoveries += 1;
                    self.mark_dead(sess, f.slot);
                    self.rebuild(sess).await?;
                }
            }
        }
    }

    /// Brings every stage of the session back to the state after the tokens
    /// fed so far: the dead candidates are replaced, the others reset, and
    /// the prefix replayed.
    async fn rebuild(&self, sess: &mut Session) -> Result<(), StageError> {
        let prefix = std::mem::take(&mut sess.fed);
        loop {
            let mut again = false;
            for slot in 0..self.slots.len() {
                if self.slots[slot].candidates[sess.picks[slot]]
                    .dead
                    .load(Ordering::Relaxed)
                {
                    self.open_slot(sess, slot).await?;
                    continue;
                }
                let link = self.slots[slot].candidates[sess.picks[slot]].link.clone();
                match self
                    .rpc(
                        &link,
                        Request::Reset {
                            session_id: sess.id,
                        },
                    )
                    .await
                {
                    Ok(_) => {}
                    Err(e) if e.is_stage_failure() => {
                        self.mark_dead(sess, slot);
                        again = true;
                    }
                    Err(e) => return Err(e),
                }
            }
            if again {
                continue;
            }
            sess.fed.clear();
            sess.chain.clear();
            sess.next_chunk = 0;
            if prefix.is_empty() {
                return Ok(());
            }
            match self
                .run_tokens(sess, &prefix, Phase::Prefill, Want::Nothing)
                .await
            {
                Ok(_) => return Ok(()),
                Err(f) if f.error.is_stage_failure() => {
                    self.mark_dead(sess, f.slot);
                }
                Err(f) => return Err(f.error),
            }
        }
    }

    /// One pass of `tokens` through all stages, in chunks, pipelined. On
    /// success the session's position, chain and timings advance.
    async fn run_tokens(
        &self,
        sess: &mut Session,
        tokens: &[u32],
        phase: Phase,
        want: Want,
    ) -> Result<Option<Vec<f32>>, SlotFailure> {
        self.run_feed(sess, Feed::Tokens(tokens), phase, want, false)
            .await
            .map(|(logits, _)| logits)
    }

    /// Like [`Self::run_tokens`] for any [`Feed`]; with `collect` the hidden
    /// states the last stage produces are returned (all chunks, in order).
    async fn run_feed(
        &self,
        sess: &mut Session,
        feed: Feed<'_>,
        phase: Phase,
        want: Want,
        collect: bool,
    ) -> Result<(Option<Vec<f32>>, Vec<u8>), SlotFailure> {
        let n_slots = self.slots.len();
        let chunk_len = self.cfg.prefill_chunk_tokens as usize;
        let base = (sess.fed.len() + sess.hidden_rows) as u32;
        let dim = sess.infos[0].hidden_dim as usize;
        let chunks = feed.chunks(chunk_len, dim);
        let n_chunks = chunks.len();
        let n_rows = feed.rows(dim);
        let outputs: Mutex<Vec<(usize, Vec<u8>)>> = Mutex::new(Vec::new());
        let first_chunk_id = sess.next_chunk;

        type Record = (usize, usize, ChainEntry, HopTiming);
        let records: Mutex<Vec<Record>> = Mutex::new(Vec::new());
        let logits_bytes: Mutex<Option<Vec<u8>>> = Mutex::new(None);

        let mut senders: Vec<Option<mpsc::Sender<Hidden>>> = (0..n_slots).map(|_| None).collect();
        let mut receivers: Vec<Option<mpsc::Receiver<Hidden>>> =
            (0..n_slots).map(|_| None).collect();
        for slot in 1..n_slots {
            let (tx, rx) = mpsc::channel(n_chunks.max(1));
            senders[slot - 1] = Some(tx);
            receivers[slot] = Some(rx);
        }

        let mut stages: Vec<BoxFuture<'_, Result<(), SlotFailure>>> = Vec::new();
        for slot in 0..n_slots {
            let mut rx = receivers[slot].take();
            let tx = senders[slot].take();
            let pick = sess.picks[slot];
            let link = self.slots[slot].candidates[pick].link.clone();
            let (lo, hi) = (self.slots[slot].layer_lo, self.slots[slot].layer_hi);
            let session_id = sess.id;
            let chunks = chunks.clone();
            let records = &records;
            let logits_bytes = &logits_bytes;
            let outputs = &outputs;
            stages.push(
                async move {
                    let fail = |error| SlotFailure { slot, error };
                    for (k, toks) in chunks.iter().enumerate() {
                        let n_tokens = toks.rows(dim) as u32;
                        let pos0 = base + (k * chunk_len) as u32;
                        let input = match rx.as_mut() {
                            None => toks.input(),
                            Some(rx) => match rx.recv().await {
                                Some(h) => {
                                    debug_assert_eq!(h.chunk, k);
                                    Input::Hidden(h.payload)
                                }
                                None => {
                                    return Err(fail(StageError::Protocol(
                                        "the previous stage ended early".into(),
                                    )));
                                }
                            },
                        };
                        let want_here = if slot + 1 < n_slots || collect {
                            Want::Hidden
                        } else if k + 1 == n_chunks {
                            want
                        } else {
                            Want::Nothing
                        };
                        let request = Request::Forward {
                            items: vec![ForwardItem {
                                session_id,
                                chunk_id: first_chunk_id + k as u64,
                                pos0,
                                n_tokens,
                                input,
                                want: want_here,
                            }],
                        };
                        let sent = Instant::now();
                        let reply = self.rpc(&link, request).await.map_err(fail)?;
                        let round_trip = sent.elapsed();
                        let item = single_result(reply, first_chunk_id + k as u64, want_here)
                            .map_err(fail)?;
                        if want_here == Want::Hidden {
                            if item.payload.len() != n_tokens as usize * dim * 4 {
                                return Err(fail(StageError::Protocol(
                                    "hidden of the wrong size".into(),
                                )));
                            }
                            let expected = commitment(
                                &self.cfg.model_id,
                                lo,
                                hi,
                                pos0,
                                n_tokens,
                                &item.payload,
                                &[],
                            );
                            if expected != item.commitment {
                                return Err(fail(StageError::Protocol(
                                    "the commitment does not match the output".into(),
                                )));
                            }
                        }
                        let entry = ChainEntry {
                            slot: slot as u32,
                            endpoint: link.label(),
                            pos0,
                            n_tokens,
                            commitment: item.commitment,
                        };
                        let hop = HopTiming {
                            slot: slot as u32,
                            phase,
                            n_tokens,
                            round_trip,
                            compute: Duration::from_micros(item.compute_us),
                        };
                        records.lock().push((k, slot, entry, hop));
                        match &tx {
                            Some(tx) => {
                                if tx
                                    .send(Hidden {
                                        chunk: k,
                                        payload: item.payload,
                                    })
                                    .await
                                    .is_err()
                                {
                                    return Err(fail(StageError::Protocol(
                                        "the next stage ended early".into(),
                                    )));
                                }
                            }
                            None => {
                                if want_here == Want::Logits {
                                    *logits_bytes.lock() = Some(item.payload);
                                } else if collect {
                                    outputs.lock().push((k, item.payload));
                                }
                            }
                        }
                    }
                    Ok(())
                }
                .boxed(),
            );
        }
        futures::future::try_join_all(stages).await?;

        let mut records = records.into_inner();
        records.sort_by_key(|(k, slot, _, _)| (*k, *slot));
        for (_, _, entry, hop) in records {
            sess.chain.push(entry);
            sess.hops.push(hop);
        }
        match feed {
            Feed::Tokens(tokens) => sess.fed.extend_from_slice(tokens),
            Feed::Hidden(_) => sess.hidden_rows += n_rows,
        }
        sess.next_chunk += n_chunks as u64;
        let mut outputs = outputs.into_inner();
        outputs.sort_by_key(|(k, _)| *k);
        let hidden: Vec<u8> = outputs.into_iter().flat_map(|(_, p)| p).collect();
        match logits_bytes.into_inner() {
            Some(b) => {
                let logits = bytes_to_f32s(&b).ok_or(SlotFailure {
                    slot: n_slots - 1,
                    error: StageError::Protocol("logits of the wrong size".into()),
                })?;
                if logits.len() != sess.infos[n_slots - 1].vocab as usize {
                    return Err(SlotFailure {
                        slot: n_slots - 1,
                        error: StageError::Protocol("logits of the wrong size".into()),
                    });
                }
                Ok((Some(logits), hidden))
            }
            None => Ok((None, hidden)),
        }
    }
}

/// What a pass feeds the first stage.
#[derive(Clone, Copy)]
enum Feed<'a> {
    Tokens(&'a [u32]),
    /// Hidden states, `f32` little-endian rows.
    Hidden(&'a [u8]),
}

impl<'a> Feed<'a> {
    fn rows(&self, dim: usize) -> usize {
        match self {
            Self::Tokens(t) => t.len(),
            Self::Hidden(h) => h.len() / (dim * 4),
        }
    }

    fn chunks(&self, rows: usize, dim: usize) -> Vec<Feed<'a>> {
        match *self {
            Self::Tokens(t) => t.chunks(rows).map(Feed::Tokens).collect(),
            Self::Hidden(h) => h.chunks(rows * dim * 4).map(Feed::Hidden).collect(),
        }
    }

    fn input(&self) -> Input {
        match self {
            Self::Tokens(t) => Input::Tokens(t.to_vec()),
            Self::Hidden(h) => Input::Hidden(h.to_vec()),
        }
    }
}

/// Timing of one step of [`Chain::decode_segment`].
#[derive(Debug, Clone, Copy)]
pub struct StepTiming {
    /// Wall time of the step through all stages, as the coordinator saw it.
    pub round_trip: Duration,
    /// Time the stages say they computed, summed.
    pub compute: Duration,
}

/// What a segment run returns.
#[derive(Debug, Clone)]
pub struct SegmentRun {
    /// The hidden states leaving the last stage, `f32` little-endian rows.
    pub hidden: Vec<u8>,
    /// The commitments of every call, by chunk then stage.
    pub chain: Vec<ChainEntry>,
    /// [`chain_digest`] of `chain`.
    pub chain_digest: [u8; 32],
    /// Timing of every call.
    pub hops: Vec<HopTiming>,
    /// Time for the whole run.
    pub total: Duration,
}

fn no_logits() -> StageError {
    StageError::Protocol("the last stage returned no logits".into())
}

fn single_result(reply: Reply, chunk_id: u64, want: Want) -> Result<ResultItem, StageError> {
    match reply {
        Reply::Results { mut items } if items.len() == 1 => {
            let item = items.remove(0);
            if item.chunk_id != chunk_id || item.kind != want {
                return Err(StageError::Protocol("result for another chunk".into()));
            }
            Ok(item)
        }
        _ => Err(StageError::Protocol(
            "forward answered with another reply".into(),
        )),
    }
}
