//! Message signing where every private-key operation is by the identity key.
//!
//! The identity key (ML-DSA-65, held in or sealed to a TPM or secure element
//! behind an [`AccountSigner`]) signs one statement per batch: the Merkle
//! root of the batch's messages. No session key exists in memory. Each
//! message travels with a [`BatchProof`] (32 bytes per tree level) and the
//! one [`RootSignature`] the batch shares. A verifier checks the root
//! signature once ([`CertificateCache`]) and then pays only hashing per
//! message.
//!
//! Batch size and flush interval are parameters ([`BatchParams`]), never
//! constants. A message waits at most the flush interval plus one hardware
//! signing time.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::account_signature::{
    AccountPublicKey, AccountSignature, AccountSigner, SlhDsaPolicy, SignatureContext,
    verify_account_signature,
};
use crate::error::{CryptoError, Result};
use crate::session::CertificateCache;

const LEAF: u8 = 0;
const NODE: u8 = 1;
const MAX_PATH: usize = 40;

fn bad(what: &str) -> CryptoError {
    CryptoError::InvalidSignature(what.to_string())
}

fn leaf_hash(message: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update([LEAF])
        .chain_update(b"tenzro/batch/leaf/v1")
        .chain_update((message.len() as u64).to_be_bytes())
        .chain_update(message)
        .finalize()
        .into()
}

fn node_hash(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update([NODE])
        .chain_update(l)
        .chain_update(r)
        .finalize()
        .into()
}

fn split(n: u64) -> u64 {
    1u64 << (63 - (n - 1).leading_zeros())
}

fn root_of(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.len() == 1 {
        return leaves[0];
    }
    let k = split(leaves.len() as u64) as usize;
    node_hash(&root_of(&leaves[..k]), &root_of(&leaves[k..]))
}

fn path_of(leaves: &[[u8; 32]], index: usize, out: &mut Vec<[u8; 32]>) {
    if leaves.len() == 1 {
        return;
    }
    let k = split(leaves.len() as u64) as usize;
    if index < k {
        path_of(&leaves[..k], index, out);
        out.push(root_of(&leaves[k..]));
    } else {
        path_of(&leaves[k..], index - k, out);
        out.push(root_of(&leaves[..k]));
    }
}

fn fold(index: u64, count: u64, leaf: [u8; 32], path: &[[u8; 32]]) -> Option<[u8; 32]> {
    if count == 1 {
        return path.is_empty().then_some(leaf);
    }
    let k = split(count);
    let (top, rest) = path.split_last()?;
    if index < k {
        Some(node_hash(&fold(index, k, leaf, rest)?, top))
    } else {
        Some(node_hash(top, &fold(index - k, count - k, leaf, rest)?))
    }
}

/// Where a message sits in a signed batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchProof {
    pub index: u32,
    pub count: u32,
    pub path: Vec<[u8; 32]>,
}

impl BatchProof {
    /// The root this proof leads to for `message`.
    pub fn root_for(&self, message: &[u8]) -> Option<[u8; 32]> {
        if self.count == 0 || self.index >= self.count || self.path.len() > MAX_PATH {
            return None;
        }
        fold(
            u64::from(self.index),
            u64::from(self.count),
            leaf_hash(message),
            &self.path,
        )
    }
}

/// The identity key's signature over a batch root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootSignature {
    pub signed_at_ms: u64,
    pub count: u32,
    pub root: [u8; 32],
    pub signature: AccountSignature,
}

impl RootSignature {
    /// The bytes the identity key signs. They name the identity, so a root
    /// signature cannot be moved to another identity.
    pub fn message(
        identity: &AccountPublicKey,
        signed_at_ms: u64,
        count: u32,
        root: &[u8; 32],
    ) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&(identity.ml_dsa.len() as u32).to_le_bytes());
        m.extend_from_slice(&identity.ml_dsa);
        match &identity.slh_dsa {
            Some(slh_dsa) => {
                m.push(1);
                m.extend_from_slice(&(slh_dsa.len() as u32).to_le_bytes());
                m.extend_from_slice(slh_dsa);
            }
            None => m.push(0),
        }
        m.extend_from_slice(&signed_at_ms.to_le_bytes());
        m.extend_from_slice(&count.to_le_bytes());
        m.extend_from_slice(root);
        m
    }

    /// The identifier of this root signature by `identity`: SHA-256 of a
    /// domain tag and [`RootSignature::message`]. It is what the identity
    /// names to revoke the batch, and with it every record signed in it.
    pub fn id(&self, identity: &AccountPublicKey) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"tenzro/batch-root/id/v2");
        h.update(Self::message(
            identity,
            self.signed_at_ms,
            self.count,
            &self.root,
        ));
        h.finalize().into()
    }

    /// Verifies under `identity`: the ML-DSA-65 signature and, for an
    /// identity that has an SLH-DSA key, the SLH-DSA leg.
    pub fn verify(&self, identity: &AccountPublicKey) -> Result<()> {
        let policy = SlhDsaPolicy::WhenPresent;
        let message = Self::message(identity, self.signed_at_ms, self.count, &self.root);
        CertificateCache::global().check(&message, &self.signature, || {
            verify_account_signature(
                identity,
                SignatureContext::BatchRoot,
                &message,
                &self.signature,
                policy,
            )
            .map(|_| ())
        })
    }
}

/// A message's signature: its place in a batch and the batch's root signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchedSignature {
    pub proof: BatchProof,
    pub root: RootSignature,
}

impl BatchedSignature {
    /// For a record made at `made_at_ms`, checked at `now_ms`: the batch was
    /// signed no earlier than the record (within `skew_ms`) and no later than
    /// now (within `skew_ms`), and the signature stands. A batch is signed
    /// after the records it holds, by up to the flush interval plus the
    /// hardware's time.
    pub fn verify_for_record(
        &self,
        identity: &AccountPublicKey,
        message: &[u8],
        made_at_ms: u64,
        now_ms: u64,
        skew_ms: u64,
    ) -> Result<()> {
        if self.root.signed_at_ms.saturating_add(skew_ms) < made_at_ms {
            return Err(bad("the batch was signed before the record was made"));
        }
        self.verify(identity, message, now_ms, skew_ms)
    }

    /// The verification a consensus verifier uses, judged by the time of the
    /// block it runs in (`block_ms`) and not by dates the signer wrote.
    ///
    /// The signing node's clock supplies `root.signed_at_ms` and the record's
    /// own date, and a key signs whatever date it is given. Both dates must
    /// lie within `max_age_ms` (plus `skew_ms`) before the block, so a date
    /// cannot be pushed back without limit; a date after the block is refused
    /// by the skew check.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_for_record_at_block(
        &self,
        identity: &AccountPublicKey,
        message: &[u8],
        made_at_ms: u64,
        block_ms: u64,
        skew_ms: u64,
        max_age_ms: u64,
    ) -> Result<()> {
        let oldest = block_ms.saturating_sub(max_age_ms).saturating_sub(skew_ms);
        if self.root.signed_at_ms < oldest {
            return Err(bad("the batch was signed too long before this block"));
        }
        if made_at_ms < oldest {
            return Err(bad("the record is dated too long before this block"));
        }
        self.verify_for_record(identity, message, made_at_ms, block_ms, skew_ms)
    }

    /// `message` is in the batch the identity signed, which was signed no
    /// later than `at_ms` plus `skew_ms`.
    pub fn verify(
        &self,
        identity: &AccountPublicKey,
        message: &[u8],
        at_ms: u64,
        skew_ms: u64,
    ) -> Result<()> {
        let root = self
            .proof
            .root_for(message)
            .ok_or_else(|| bad("batch proof"))?;
        if root != self.root.root || self.proof.count != self.root.count {
            return Err(bad("batch proof"));
        }
        if self.root.signed_at_ms > at_ms.saturating_add(skew_ms) {
            return Err(bad("batch signed in the future"));
        }
        self.root.verify(identity)
    }
}

/// Governed, not constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchParams {
    pub max_batch: usize,
    pub flush_interval_ms: u64,
}

/// Collects messages and has the hardware identity key sign a batch root.
pub struct HardwareBatcher {
    identity: Arc<dyn AccountSigner>,
    params: BatchParams,
    pending: Vec<Vec<u8>>,
    oldest_ms: Option<u64>,
}

impl HardwareBatcher {
    pub fn new(identity: Arc<dyn AccountSigner>, params: BatchParams) -> Result<Self> {
        if params.max_batch == 0 || params.max_batch > u32::MAX as usize {
            return Err(bad("batch size out of range"));
        }
        Ok(Self {
            identity,
            params,
            pending: Vec::new(),
            oldest_ms: None,
        })
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// The most messages one batch holds.
    pub fn capacity(&self) -> usize {
        self.params.max_batch
    }

    /// Drops everything pending without signing it.
    pub fn discard(&mut self) {
        self.pending.clear();
        self.oldest_ms = None;
    }

    /// Adds a message; signs when the batch is full. A failed hardware
    /// signature keeps the messages pending.
    pub fn submit(
        &mut self,
        message: Vec<u8>,
        now_ms: u64,
    ) -> Result<Option<Vec<BatchedSignature>>> {
        self.oldest_ms.get_or_insert(now_ms);
        self.pending.push(message);
        if self.pending.len() >= self.params.max_batch {
            return self.flush(now_ms).map(Some);
        }
        Ok(None)
    }

    /// Signs the pending messages once the oldest has waited the interval.
    pub fn tick(&mut self, now_ms: u64) -> Result<Option<Vec<BatchedSignature>>> {
        match self.oldest_ms {
            Some(t) if now_ms.saturating_sub(t) >= self.params.flush_interval_ms => {
                self.flush(now_ms).map(Some)
            }
            _ => Ok(None),
        }
    }

    /// One hardware signature over everything pending.
    pub fn flush(&mut self, now_ms: u64) -> Result<Vec<BatchedSignature>> {
        if self.pending.is_empty() {
            return Err(bad("nothing to sign"));
        }
        let leaves: Vec<[u8; 32]> = self.pending.iter().map(|m| leaf_hash(m)).collect();
        let root = root_of(&leaves);
        let count = leaves.len() as u32;
        let message = RootSignature::message(self.identity.public_key(), now_ms, count, &root);
        let signature = self.identity.sign(SignatureContext::BatchRoot, &message)?;
        let root_sig = RootSignature {
            signed_at_ms: now_ms,
            count,
            root,
            signature,
        };
        root_sig.verify(self.identity.public_key())?;
        let out = (0..leaves.len())
            .map(|i| {
                let mut path = Vec::new();
                path_of(&leaves, i, &mut path);
                BatchedSignature {
                    proof: BatchProof {
                        index: i as u32,
                        count,
                        path,
                    },
                    root: root_sig.clone(),
                }
            })
            .collect();
        self.pending.clear();
        self.oldest_ms = None;
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Signing without waiting for the caller to block on a batch
// ---------------------------------------------------------------------------

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

type Waiter = mpsc::Sender<BatchedSignature>;

/// A pending batched signature: resolves when the batch it joined is signed.
pub struct Ticket {
    signed: mpsc::Receiver<BatchedSignature>,
    at_hardware: Arc<AtomicBool>,
}

/// How often a ticket past its deadline looks again while the hardware signs.
const HARDWARE_WAIT_STEP: Duration = Duration::from_millis(50);

impl Ticket {
    /// Waits for the batch to be signed. `timeout` covers the time before the
    /// batch reaches the hardware: a batch the hardware is signing when it
    /// passes is waited for, at most [`MAX_ADAPTIVE_EXTRA`] longer.
    pub fn wait(self, timeout: Duration) -> Result<BatchedSignature> {
        let mut signed = self.signed.recv_timeout(timeout);
        let late = Instant::now();
        while matches!(signed, Err(mpsc::RecvTimeoutError::Timeout))
            && self.at_hardware.load(Ordering::Relaxed)
            && late.elapsed() < MAX_ADAPTIVE_EXTRA
        {
            signed = self.signed.recv_timeout(HARDWARE_WAIT_STEP);
        }
        signed.map_err(|e| match e {
            mpsc::RecvTimeoutError::Timeout => bad("the batch was not signed in time"),
            mpsc::RecvTimeoutError::Disconnected => {
                bad("the batch was dropped without a signature")
            }
        })
    }
}

/// Most extra time an adaptive wait adds to a signer's base wait.
pub const MAX_ADAPTIVE_EXTRA: Duration = Duration::from_secs(28);

struct State {
    batcher: HardwareBatcher,
    waiting: Vec<Waiter>,
    last_immediate_ms: Option<u64>,
}

/// A hardware identity's batch signing, shared by every record type of a
/// node. `submit` joins the next batch and returns a [`Ticket`]; `tick` is
/// driven by a timer and signs a batch that has waited the flush interval;
/// `sign_now` signs at once (a batch of everything pending), under a governed
/// minimum interval, for the callers that cannot wait. Every path ends in the
/// identity key's hardware; no key is held here.
pub struct BatchService {
    identity: Arc<dyn AccountSigner>,
    state: Mutex<State>,
    immediate_min_interval_ms: u64,
    /// Recent worst hardware time for one flush attempt, in ms: it follows
    /// the slowest attempt up at once and decays a quarter per attempt.
    slow_flush_ms: AtomicU64,
    /// Set while a call that may sign holds the hardware.
    at_hardware: Arc<AtomicBool>,
}

/// Marks the hardware as signing until dropped.
struct Signing<'a>(&'a AtomicBool);

impl<'a> Signing<'a> {
    fn begin(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::Relaxed);
        Self(flag)
    }
}

impl Drop for Signing<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

impl BatchService {
    pub fn new(
        identity: Arc<dyn AccountSigner>,
        params: BatchParams,
        immediate_min_interval_ms: u64,
    ) -> Result<Self> {
        let batcher = HardwareBatcher::new(identity.clone(), params)?;
        Ok(Self {
            identity,
            state: Mutex::new(State {
                batcher,
                waiting: Vec::new(),
                last_immediate_ms: None,
            }),
            immediate_min_interval_ms,
            slow_flush_ms: AtomicU64::new(0),
            at_hardware: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Recent worst hardware time of one flush attempt, failed attempts
    /// included. A signer waits longer while the hardware is slow.
    pub fn observed_flush_ms(&self) -> u64 {
        self.slow_flush_ms.load(Ordering::Relaxed)
    }

    fn note_flush(&self, started: std::time::Instant) {
        let took = started.elapsed().as_millis() as u64;
        let prev = self.slow_flush_ms.load(Ordering::Relaxed);
        self.slow_flush_ms
            .store(took.max(prev - prev / 4), Ordering::Relaxed);
    }

    /// The identity whose hardware key signs.
    pub fn identity(&self) -> &AccountPublicKey {
        self.identity.public_key()
    }

    /// Most messages that may wait for a signature: a hardware that keeps
    /// failing does not grow the queue without bound.
    const QUEUE_FACTOR: usize = 16;

    /// Called under the lock before any message is taken.
    ///
    /// `admitting` is true for a call that would add a message: only such a
    /// call is refused when the queue is full. A tick never is, because it is
    /// what empties the queue once the hardware signs again.
    fn gate(st: &mut State, admitting: bool) -> Result<()> {
        if admitting && st.batcher.pending() >= st.batcher.capacity() * Self::QUEUE_FACTOR {
            return Err(bad(
                "the signing queue is full: the hardware is not signing",
            ));
        }
        Ok(())
    }

    fn resolve(waiting: &mut Vec<Waiter>, sigs: Vec<BatchedSignature>) {
        for (w, sig) in waiting.drain(..).zip(sigs) {
            let _ = w.send(sig);
        }
    }

    /// Joins the next batch. A batch that fills is signed now; if the
    /// hardware fails, the messages stay pending and `tick` retries.
    pub fn submit(&self, message: Vec<u8>, now_ms: u64) -> Result<Ticket> {
        let (tx, rx) = mpsc::channel();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::gate(&mut st, true)?;
        st.waiting.push(tx);
        let _signing = (st.batcher.pending() + 1 >= st.batcher.capacity())
            .then(|| Signing::begin(&self.at_hardware));
        let started = std::time::Instant::now();
        let flushed = st.batcher.submit(message, now_ms);
        if !matches!(flushed, Ok(None)) {
            self.note_flush(started);
        }
        if let Ok(Some(sigs)) = flushed {
            Self::resolve(&mut st.waiting, sigs);
        }
        Ok(Ticket {
            signed: rx,
            at_hardware: self.at_hardware.clone(),
        })
    }

    /// Signs the pending batch when its oldest message has waited the
    /// interval. Returns how many tickets resolved.
    pub fn tick(&self, now_ms: u64) -> Result<usize> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.batcher.pending() > 0 {
            Self::gate(&mut st, false)?;
        }
        // A failed signature leaves everything pending and the next tick tries
        // the whole queue again; submissions are refused while it is full, so
        // the retry is bounded and the queue empties when the hardware recovers.
        let _signing = (st.batcher.pending() > 0).then(|| Signing::begin(&self.at_hardware));
        let started = std::time::Instant::now();
        let ticked = st.batcher.tick(now_ms);
        if !matches!(ticked, Ok(None)) {
            self.note_flush(started);
        }
        match ticked? {
            Some(sigs) => {
                let n = sigs.len();
                Self::resolve(&mut st.waiting, sigs);
                Ok(n)
            }
            None => Ok(0),
        }
    }

    /// Signs `message` now, with everything already pending in the same
    /// batch. Refused when the previous immediate signature was less than
    /// the governed interval ago, so the hardware is not driven per message.
    pub fn sign_now(&self, message: Vec<u8>, now_ms: u64) -> Result<BatchedSignature> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::gate(&mut st, true)?;
        if let Some(last) = st.last_immediate_ms
            && now_ms.saturating_sub(last) < self.immediate_min_interval_ms
        {
            return Err(bad("immediate signing is rate limited"));
        }
        let (tx, rx) = mpsc::channel();
        st.waiting.push(tx);
        // The message joins the pending batch and the batch is signed now:
        // by the batcher when the message filled it, otherwise forced here.
        // Either way the signatures go to the waiters, in order.
        let signing = Signing::begin(&self.at_hardware);
        let started = std::time::Instant::now();
        let flushed = match st.batcher.submit(message, now_ms) {
            Ok(Some(sigs)) => Ok(sigs),
            Ok(None) => st.batcher.flush(now_ms),
            Err(e) => Err(e),
        };
        self.note_flush(started);
        drop(signing);
        let sigs = flushed?;
        Self::resolve(&mut st.waiting, sigs);
        st.last_immediate_ms = Some(now_ms);
        rx.try_recv().map_err(|_| bad("the batch was not signed"))
    }
}

// ---------------------------------------------------------------------------
// The signature field of a record
// ---------------------------------------------------------------------------

/// A record's signature: the identity key's hardware signature over the
/// Merkle root of a batch of records, with the record's path to that root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordSignature {
    pub batched: BatchedSignature,
}

static BATCH_SKEW_MS: AtomicU64 = AtomicU64::new(60_000);

/// How far ahead of the verifier's clock a batch may have been signed. A
/// process-wide value, 60 seconds unless a caller sets it; it is not a governed
/// parameter and the node does not set it from chain state, so every node
/// judges with the same constant.
pub fn set_batch_skew_ms(ms: u64) {
    BATCH_SKEW_MS.store(ms, Ordering::Relaxed);
}

pub fn batch_skew_ms() -> u64 {
    BATCH_SKEW_MS.load(Ordering::Relaxed)
}

impl RecordSignature {
    pub fn batched(sig: BatchedSignature) -> Self {
        Self { batched: sig }
    }

    /// Verified at `at_ms` (the batch's own date), within the clock skew.
    pub fn verify(&self, identity: &AccountPublicKey, message: &[u8], at_ms: u64) -> Result<()> {
        self.batched
            .verify(identity, message, at_ms, batch_skew_ms())
    }

    /// Verified now.
    pub fn verify_now(&self, identity: &AccountPublicKey, message: &[u8]) -> Result<()> {
        self.verify(identity, message, crate::session::now_ms())
    }
}

// ---------------------------------------------------------------------------
// One signing interface for records
// ---------------------------------------------------------------------------

/// Signs a record for the node's identity. A record type holds a
/// [`RecordSignature`] (or the batched form its wire format carries) and
/// takes this trait where it once took a session signer, so the signing
/// form is chosen by the node, not by the record.
pub trait RecordSigner: Send + Sync {
    /// The identity the signatures verify under.
    fn identity(&self) -> &AccountPublicKey;
    /// Signs `message`. The batched signer waits for its batch to be signed
    /// in hardware, at most its configured time.
    fn sign_record(&self, message: &[u8]) -> Result<RecordSignature>;
}

/// A record signer for tests: every record is signed in a batch of one at
/// once, with no ticker.
#[cfg(any(test, feature = "test-keys"))]
pub struct ImmediateRecordSigner(BatchService);

#[cfg(any(test, feature = "test-keys"))]
impl ImmediateRecordSigner {
    pub fn new(identity: Arc<dyn AccountSigner>) -> Self {
        Self(
            BatchService::new(
                identity,
                BatchParams {
                    max_batch: 8,
                    flush_interval_ms: 1_000,
                },
                0,
            )
            .expect("a batch service over a test identity"),
        )
    }

    pub fn identity(&self) -> &AccountPublicKey {
        self.0.identity()
    }
}

#[cfg(any(test, feature = "test-keys"))]
impl RecordSigner for ImmediateRecordSigner {
    fn identity(&self) -> &AccountPublicKey {
        self.0.identity()
    }
    fn sign_record(&self, message: &[u8]) -> Result<RecordSignature> {
        self.0
            .sign_now(message.to_vec(), crate::session::now_ms())
            .map(RecordSignature::batched)
    }
}

impl<T: RecordSigner + ?Sized> RecordSigner for Arc<T> {
    fn identity(&self) -> &AccountPublicKey {
        (**self).identity()
    }
    fn sign_record(&self, message: &[u8]) -> Result<RecordSignature> {
        (**self).sign_record(message)
    }
}

/// A [`RecordSigner`] over the node's hardware batch service: every
/// private-key operation of the identity happens in hardware.
pub struct BatchRecordSigner {
    service: Arc<BatchService>,
    wait: Duration,
}

impl BatchRecordSigner {
    /// `wait` bounds how long one signature waits for its batch while the
    /// hardware is quick; while it is slow the wait grows by three times the
    /// slowest recent flush, at most [`MAX_ADAPTIVE_EXTRA`].
    pub fn new(service: Arc<BatchService>, wait: Duration) -> Self {
        Self { service, wait }
    }

    /// The batch service behind this signer.
    pub fn service(&self) -> &Arc<BatchService> {
        &self.service
    }

    /// How long a signature requested now waits for its batch.
    pub fn current_wait(&self) -> Duration {
        let extra = Duration::from_millis(self.service.observed_flush_ms().saturating_mul(3));
        self.wait + extra.min(MAX_ADAPTIVE_EXTRA)
    }
}

impl RecordSigner for BatchRecordSigner {
    fn identity(&self) -> &AccountPublicKey {
        self.service.identity()
    }
    fn sign_record(&self, message: &[u8]) -> Result<RecordSignature> {
        let ticket = self
            .service
            .submit(message.to_vec(), crate::session::now_ms())?;
        ticket
            .wait(self.current_wait())
            .map(RecordSignature::batched)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_signature::testing::TestAccountSigner;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Counted(TestAccountSigner, AtomicUsize);
    impl AccountSigner for Counted {
        fn sign(&self, c: SignatureContext, m: &[u8]) -> Result<AccountSignature> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.sign(c, m)
        }
        fn public_key(&self) -> &AccountPublicKey {
            self.0.public_key()
        }
        fn sign_external(&self, d: &[u8]) -> Result<Vec<u8>> {
            self.0.sign_external(d)
        }
        fn external_public_key(&self) -> &[u8] {
            self.0.external_public_key()
        }
    }

    const P: BatchParams = BatchParams {
        max_batch: 4,
        flush_interval_ms: 1_000,
    };

    /// A hardware that takes `delay` per signature.
    struct Slow(TestAccountSigner, Duration);
    impl AccountSigner for Slow {
        fn sign(&self, c: SignatureContext, m: &[u8]) -> Result<AccountSignature> {
            std::thread::sleep(self.1);
            self.0.sign(c, m)
        }
        fn public_key(&self) -> &AccountPublicKey {
            self.0.public_key()
        }
        fn sign_external(&self, d: &[u8]) -> Result<Vec<u8>> {
            self.0.sign_external(d)
        }
        fn external_public_key(&self) -> &[u8] {
            self.0.external_public_key()
        }
    }

    #[test]
    fn a_slow_hardware_lengthens_the_signer_wait_within_the_cap() {
        let slow = Arc::new(Slow(
            TestAccountSigner::new(44),
            Duration::from_millis(80),
        ));
        let svc = Arc::new(BatchService::new(slow, P, 0).unwrap());
        let signer = BatchRecordSigner::new(svc.clone(), Duration::from_millis(500));
        assert_eq!(signer.current_wait(), Duration::from_millis(500));
        svc.sign_now(b"a".to_vec(), 10).unwrap();
        assert!(svc.observed_flush_ms() >= 80);
        let w = signer.current_wait();
        assert!(w >= Duration::from_millis(500 + 3 * 80), "{w:?}");
        assert!(w <= Duration::from_millis(500) + MAX_ADAPTIVE_EXTRA);
        // A hardware stall far past the cap does not grow the wait without bound.
        svc.slow_flush_ms.store(600_000, Ordering::Relaxed);
        assert_eq!(
            signer.current_wait(),
            Duration::from_millis(500) + MAX_ADAPTIVE_EXTRA
        );
    }

    #[test]
    fn the_observed_flush_time_decays_as_the_hardware_recovers() {
        let id = Arc::new(Counted(TestAccountSigner::new(45), AtomicUsize::new(0)));
        let svc = BatchService::new(id, P, 0).unwrap();
        svc.slow_flush_ms.store(4_000, Ordering::Relaxed);
        svc.sign_now(b"a".to_vec(), 10).unwrap();
        assert_eq!(svc.observed_flush_ms(), 3_000);
    }

    #[test]
    fn a_ticket_waits_for_the_flush_that_is_signing_its_batch() {
        let slow = Arc::new(Slow(
            TestAccountSigner::new(46),
            Duration::from_millis(400),
        ));
        let svc = Arc::new(BatchService::new(slow, P, 0).unwrap());
        let ticket = svc.submit(b"a".to_vec(), 0).unwrap();
        let ticker = {
            let svc = svc.clone();
            std::thread::spawn(move || svc.tick(2_000))
        };
        // The deadline passes while the hardware signs; the signature arrives.
        ticket.wait(Duration::from_millis(100)).unwrap();
        assert_eq!(ticker.join().unwrap().unwrap(), 1);
        // Nothing at the hardware: the deadline stands.
        let idle = svc.submit(b"b".to_vec(), 3_000).unwrap();
        assert!(idle.wait(Duration::from_millis(20)).is_err());
    }

    fn rig(seed: u8) -> (Arc<Counted>, HardwareBatcher) {
        let id = Arc::new(Counted(TestAccountSigner::new(seed), AtomicUsize::new(0)));
        (id.clone(), HardwareBatcher::new(id, P).unwrap())
    }

    #[test]
    fn a_full_batch_costs_one_hardware_signature_and_every_member_verifies() {
        let (id, mut b) = rig(31);
        for i in 0..3u8 {
            assert!(b.submit(vec![i], 100).unwrap().is_none());
        }
        let sigs = b.submit(vec![3], 100).unwrap().unwrap();
        assert_eq!(id.1.load(Ordering::SeqCst), 1);
        for (i, s) in sigs.iter().enumerate() {
            let again: BatchedSignature =
                serde_json::from_slice(&serde_json::to_vec(s).unwrap()).unwrap();
            again.verify(id.public_key(), &[i as u8], 200, 0).unwrap();
            assert!(again.verify(id.public_key(), b"x", 200, 0).is_err());
        }
    }

    #[test]
    fn a_partial_batch_flushes_at_the_interval_only() {
        let (id, mut b) = rig(32);
        b.submit(b"a".to_vec(), 1_000).unwrap();
        assert!(b.tick(1_999).unwrap().is_none());
        let s = b.tick(2_000).unwrap().unwrap();
        s[0].verify(id.public_key(), b"a", 2_000, 0).unwrap();
        assert!(b.tick(9_999).unwrap().is_none());
    }

    #[test]
    fn tampering_another_identity_and_a_classical_signature_are_refused() {
        let (id, mut b) = rig(33);
        b.submit(b"a".to_vec(), 10).unwrap();
        let s = b.flush(10).unwrap().remove(0);
        let mut t = s.clone();
        t.root.count += 1;
        assert!(t.verify(id.public_key(), b"a", 20, 0).is_err());
        let mut t = s.clone();
        t.root.signed_at_ms += 1;
        assert!(t.verify(id.public_key(), b"a", 20, 0).is_err());
        let other = TestAccountSigner::new(34);
        assert!(s.verify(other.public_key(), b"a", 20, 0).is_err());
        // A P-256 signature where the ML-DSA-65 one belongs.
        let mut classical = s.clone();
        classical.root.signature.ml_dsa = id.0.sign_external(b"a").unwrap();
        assert!(classical.verify(id.public_key(), b"a", 20, 0).is_err());
        // The future: signed later than the verifier's time plus skew.
        assert!(s.verify(id.public_key(), b"a", 5, 0).is_err());
        s.verify(id.public_key(), b"a", 5, 5).unwrap();
    }

    #[test]
    fn every_batch_size_proves_every_member_and_nothing_else() {
        let id = Arc::new(Counted(TestAccountSigner::new(36), AtomicUsize::new(0)));
        for n in 1..=9usize {
            let mut b = HardwareBatcher::new(
                id.clone(),
                BatchParams {
                    max_batch: 64,
                    flush_interval_ms: 1,
                },
            )
            .unwrap();
            for i in 0..n {
                b.submit(vec![i as u8; 3], 0).unwrap();
            }
            let sigs = b.flush(0).unwrap();
            for (i, s) in sigs.iter().enumerate() {
                s.verify(id.public_key(), &[i as u8; 3], 0, 0).unwrap();
                let mut moved = s.clone();
                moved.proof.index = (s.proof.index + 1) % s.proof.count;
                if n > 1 {
                    assert!(moved.verify(id.public_key(), &[i as u8; 3], 0, 0).is_err());
                }
            }
        }
    }

    /// A batched signature stands for the one message it was made for:
    /// not for another member of its batch, not for the message with any
    /// bit changed, cut short or extended, not under a changed root, path
    /// or count, and not for the bytes of an inner node of the tree.
    #[test]
    fn a_batched_signature_binds_the_message_it_was_made_for_and_no_other() {
        let id = Arc::new(Counted(TestAccountSigner::new(52), AtomicUsize::new(0)));
        let refused = |s: &BatchedSignature, m: &[u8]| s.verify(id.public_key(), m, 0, 0).is_err();
        for n in 1..=8usize {
            let messages: Vec<Vec<u8>> = (0..n)
                .map(|i| format!("record {i} of {n}").into_bytes())
                .collect();
            let mut b = HardwareBatcher::new(
                id.clone(),
                BatchParams {
                    max_batch: 64,
                    flush_interval_ms: 1,
                },
            )
            .unwrap();
            for m in &messages {
                b.submit(m.clone(), 0).unwrap();
            }
            let sigs = b.flush(0).unwrap();
            assert_eq!(sigs.len(), n);
            for (i, s) in sigs.iter().enumerate() {
                let own = &messages[i];
                s.verify(id.public_key(), own, 0, 0).unwrap();
                for (j, other) in messages.iter().enumerate() {
                    assert_eq!(refused(s, other), j != i, "member {j} under proof {i}");
                }
                for byte in 0..own.len() {
                    for bit in 0..8 {
                        let mut m = own.clone();
                        m[byte] ^= 1 << bit;
                        assert!(refused(s, &m), "bit {bit} of byte {byte}");
                    }
                }
                let mut longer = own.clone();
                longer.push(0);
                assert!(refused(s, &longer));
                assert!(refused(s, &own[..own.len() - 1]));
                assert!(refused(s, b""));

                let mut t = s.clone();
                t.root.root[0] ^= 1;
                assert!(refused(&t, own));
                for k in 0..s.proof.path.len() {
                    let mut t = s.clone();
                    t.proof.path[k][31] ^= 1;
                    assert!(refused(&t, own), "path element {k}");
                }
                let mut t = s.clone();
                t.proof.path.push([0; 32]);
                assert!(refused(&t, own));
                if !s.proof.path.is_empty() {
                    let mut t = s.clone();
                    t.proof.path.pop();
                    assert!(refused(&t, own));
                }
                let mut t = s.clone();
                t.proof.count += 1;
                assert!(refused(&t, own));
            }
            // The two halves under the root, presented as a message: the
            // leaf and node hashes are separate domains.
            if n >= 2 {
                let leaves: Vec<[u8; 32]> = messages.iter().map(|m| leaf_hash(m)).collect();
                let k = split(n as u64) as usize;
                let mut inner = root_of(&leaves[..k]).to_vec();
                inner.extend_from_slice(&root_of(&leaves[k..]));
                assert_eq!(
                    node_hash(&root_of(&leaves[..k]), &root_of(&leaves[k..])),
                    sigs[0].root.root
                );
                let mut t = sigs[0].clone();
                t.proof = BatchProof {
                    index: 0,
                    count: 1,
                    path: Vec::new(),
                };
                t.root.count = 1;
                assert!(refused(&t, &inner));
                assert_ne!(t.proof.root_for(&inner), Some(sigs[0].root.root));
            }
        }
    }

    #[test]
    fn a_batched_record_round_trips_and_verifies() {
        let id = Arc::new(Counted(TestAccountSigner::new(41), AtomicUsize::new(0)));
        let mut b = HardwareBatcher::new(id.clone(), P).unwrap();
        b.submit(b"m".to_vec(), crate::session::now_ms()).unwrap();
        let sig = b.flush(crate::session::now_ms()).unwrap().remove(0);
        let rec = RecordSignature::batched(sig);
        let bytes = serde_json::to_vec(&rec).unwrap();
        let again: RecordSignature = serde_json::from_slice(&bytes).unwrap();
        again.verify_now(id.public_key(), b"m").unwrap();
        assert!(again.verify_now(id.public_key(), b"x").is_err());
    }

    /// The JSON form of a record's signature, pinned: a release that
    /// changes it changes this vector on purpose or not at all. Records
    /// written by one release are read by the next.
    const RECORD_SIGNATURE_VECTOR: &str = concat!(
        "{\"batched\":{\"proof\":{\"index\":1,\"count\":3,\"path\":[",
        "[17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17],",
        "[34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34,34]]},",
        "\"root\":{\"signed_at_ms\":1700000000000,\"count\":3,\"root\":",
        "[51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51,51],",
        "\"signature\":{\"ml_dsa\":\"5555555555555555\"}}}}",
    );

    fn vector_signature() -> RecordSignature {
        RecordSignature {
            batched: BatchedSignature {
                proof: BatchProof {
                    index: 1,
                    count: 3,
                    path: vec![[0x11; 32], [0x22; 32]],
                },
                root: RootSignature {
                    signed_at_ms: 1_700_000_000_000,
                    count: 3,
                    root: [0x33; 32],
                    signature: AccountSignature::new(vec![0x55; 8]),
                },
            },
        }
    }

    #[test]
    fn the_record_signature_form_is_the_pinned_vector() {
        let sig = vector_signature();
        assert_eq!(
            serde_json::to_string(&sig).unwrap(),
            RECORD_SIGNATURE_VECTOR
        );
        let read: RecordSignature = serde_json::from_str(RECORD_SIGNATURE_VECTOR).unwrap();
        assert_eq!(read, sig);
    }

    #[test]
    fn a_record_signature_in_another_form_is_refused() {
        let good: serde_json::Value = serde_json::from_str(RECORD_SIGNATURE_VECTOR).unwrap();
        // The bare batched signature, without the record's field around it.
        assert!(serde_json::from_value::<RecordSignature>(good["batched"].clone()).is_err());
        // A field of the proof or of the root missing.
        for (outer, field) in [
            ("proof", "count"),
            ("proof", "path"),
            ("root", "signed_at_ms"),
        ] {
            let mut cut = good.clone();
            cut["batched"][outer].as_object_mut().unwrap().remove(field);
            assert!(
                serde_json::from_value::<RecordSignature>(cut).is_err(),
                "{outer}.{field}"
            );
        }
        // A path element or a root that is not 32 bytes.
        let mut short = good.clone();
        short["batched"]["proof"]["path"][0]
            .as_array_mut()
            .unwrap()
            .pop();
        assert!(serde_json::from_value::<RecordSignature>(short).is_err());
        let mut short = good.clone();
        short["batched"]["root"]["root"]
            .as_array_mut()
            .unwrap()
            .pop();
        assert!(serde_json::from_value::<RecordSignature>(short).is_err());
    }

    #[test]
    fn every_batched_record_signature_reads_back_as_written_and_still_verifies() {
        let id = Arc::new(Counted(TestAccountSigner::new(61), AtomicUsize::new(0)));
        for n in 1..=9usize {
            let mut b = HardwareBatcher::new(
                id.clone(),
                BatchParams {
                    max_batch: 64,
                    flush_interval_ms: 1,
                },
            )
            .unwrap();
            for i in 0..n {
                b.submit(vec![i as u8; i + 1], 0).unwrap();
            }
            for (i, sig) in b.flush(0).unwrap().into_iter().enumerate() {
                let rec = RecordSignature::batched(sig);
                let json = serde_json::to_string(&rec).unwrap();
                let read: RecordSignature = serde_json::from_str(&json).unwrap();
                assert_eq!(read, rec);
                assert_eq!(serde_json::to_string(&read).unwrap(), json);
                read.batched
                    .verify(id.public_key(), &vec![i as u8; i + 1], 0, 0)
                    .unwrap();
            }
        }
    }

    #[test]
    fn the_service_resolves_tickets_on_a_full_batch_and_on_the_timer() {
        let id = Arc::new(Counted(TestAccountSigner::new(42), AtomicUsize::new(0)));
        let svc = BatchService::new(id.clone(), P, 0).unwrap();
        let t: Vec<_> = (0..4u8).map(|i| svc.submit(vec![i], 10).unwrap()).collect();
        assert_eq!(id.1.load(Ordering::SeqCst), 1);
        for (i, t) in t.into_iter().enumerate() {
            let s = t.wait(Duration::from_millis(10)).unwrap();
            s.verify(id.public_key(), &[i as u8], 10, 0).unwrap();
        }
        let t = svc.submit(b"late".to_vec(), 100).unwrap();
        assert_eq!(svc.tick(500).unwrap(), 0);
        assert_eq!(svc.tick(1_100).unwrap(), 1);
        t.wait(Duration::from_millis(10)).unwrap();
        assert_eq!(id.1.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn the_immediate_path_is_hardware_signed_and_rate_limited() {
        let id = Arc::new(Counted(TestAccountSigner::new(43), AtomicUsize::new(0)));
        let svc = BatchService::new(id.clone(), P, 1_000).unwrap();
        let waiting = svc.submit(b"queued".to_vec(), 0).unwrap();
        let s = svc.sign_now(b"now".to_vec(), 10).unwrap();
        s.verify(id.public_key(), b"now", 10, 0).unwrap();
        // The queued message rode the same hardware signature.
        waiting.wait(Duration::from_millis(10)).unwrap();
        assert_eq!(id.1.load(Ordering::SeqCst), 1);
        assert!(svc.sign_now(b"again".to_vec(), 500).is_err());
        svc.sign_now(b"later".to_vec(), 1_010).unwrap();
        assert_eq!(id.1.load(Ordering::SeqCst), 2);
    }

    /// An immediate signature whose message fills the batch is signed by
    /// that fill. The tickets already waiting get the signatures of their own
    /// messages, the immediate caller gets its own, and the next batch goes
    /// to its own tickets.
    #[test]
    fn an_immediate_signature_that_fills_the_batch_resolves_every_ticket_with_its_own_message() {
        let id = Arc::new(Counted(TestAccountSigner::new(44), AtomicUsize::new(0)));
        let svc = BatchService::new(id.clone(), P, 0).unwrap();
        let queued: Vec<_> = (0..3u8).map(|i| svc.submit(vec![i], 10).unwrap()).collect();
        let now = svc.sign_now(b"now".to_vec(), 10).unwrap();
        now.verify(id.public_key(), b"now", 10, 0).unwrap();
        assert_eq!(id.1.load(Ordering::SeqCst), 1);
        for (i, t) in queued.into_iter().enumerate() {
            let s = t.wait(Duration::from_millis(10)).unwrap();
            s.verify(id.public_key(), &[i as u8], 10, 0).unwrap();
        }
        let next: Vec<_> = (10..14u8)
            .map(|i| svc.submit(vec![i], 20).unwrap())
            .collect();
        for (i, t) in next.into_iter().enumerate() {
            let s = t.wait(Duration::from_millis(10)).unwrap();
            s.verify(id.public_key(), &[10 + i as u8], 20, 0).unwrap();
        }
        assert_eq!(id.1.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn the_record_signer_signs_records_that_verify() {
        let id = Arc::new(Counted(TestAccountSigner::new(91), AtomicUsize::new(0)));
        let svc = Arc::new(
            BatchService::new(
                id.clone(),
                BatchParams {
                    max_batch: 1,
                    flush_interval_ms: 1_000,
                },
                0,
            )
            .unwrap(),
        );
        let signer: Box<dyn RecordSigner> =
            Box::new(BatchRecordSigner::new(svc, Duration::from_millis(100)));
        assert_eq!(signer.identity(), id.public_key());
        let sig = signer.sign_record(b"rec").unwrap();
        sig.verify_now(signer.identity(), b"rec").unwrap();
        assert!(sig.verify_now(signer.identity(), b"other").is_err());
    }

    // -- dates are judged at block time ------------------------------------------

    #[test]
    fn a_root_is_accepted_within_the_window_and_refused_beyond_it() {
        let from = 100_000_000;
        let id = Arc::new(TestAccountSigner::new(12));
        let pk = id.public_key().clone();
        let mut b = HardwareBatcher::new(id, P).unwrap();
        b.submit(b"r".to_vec(), from + 10_000).unwrap();
        let sig = b.flush(from + 10_000).unwrap().remove(0);
        sig.verify_for_record_at_block(
            &pk,
            b"r",
            from + 10_000,
            from + 20_000,
            60_000,
            3_600_000,
        )
        .unwrap();
        assert!(
            sig.verify_for_record_at_block(
                &pk,
                b"r",
                from + 10_000,
                from + 10_000_000,
                60_000,
                3_600_000
            )
            .is_err()
        );
        // A record dated long before its root is refused for its own date.
        assert!(
            sig.verify_for_record_at_block(&pk, b"r", 1, from + 20_000, 60_000, 3_600_000)
                .is_err()
        );
    }


    struct Failing(TestAccountSigner, AtomicUsize);
    impl AccountSigner for Failing {
        fn sign(&self, _: SignatureContext, _: &[u8]) -> Result<AccountSignature> {
            self.1.fetch_add(1, Ordering::SeqCst);
            Err(bad("the hardware is busy"))
        }
        fn public_key(&self) -> &AccountPublicKey {
            self.0.public_key()
        }
        fn sign_external(&self, d: &[u8]) -> Result<Vec<u8>> {
            self.0.sign_external(d)
        }
        fn external_public_key(&self) -> &[u8] {
            self.0.external_public_key()
        }
    }

    #[test]
    fn a_hardware_that_keeps_failing_does_not_grow_the_queue_without_bound() {
        let id = Arc::new(Failing(TestAccountSigner::new(14), AtomicUsize::new(0)));
        let svc = BatchService::new(id, P, 0).unwrap();
        let accepted = (0..1_000)
            .filter(|i| svc.submit(vec![*i as u8, (*i >> 8) as u8], 1).is_ok())
            .count();
        assert_eq!(accepted, P.max_batch * 16);
    }

    struct Flaky(TestAccountSigner, AtomicUsize, usize);
    impl AccountSigner for Flaky {
        fn sign(&self, c: SignatureContext, m: &[u8]) -> Result<AccountSignature> {
            if self.1.fetch_add(1, Ordering::SeqCst) < self.2 {
                return Err(bad("the hardware is busy"));
            }
            self.0.sign(c, m)
        }
        fn public_key(&self) -> &AccountPublicKey {
            self.0.public_key()
        }
        fn sign_external(&self, d: &[u8]) -> Result<Vec<u8>> {
            self.0.sign_external(d)
        }
        fn external_public_key(&self) -> &[u8] {
            self.0.external_public_key()
        }
    }

    #[test]
    fn a_full_queue_empties_and_signing_resumes_once_the_hardware_recovers() {
        let id = Arc::new(Flaky(
            TestAccountSigner::new(15),
            AtomicUsize::new(0),
            100,
        ));
        let svc = BatchService::new(id.clone(), P, 0).unwrap();
        let cap = P.max_batch * 16;
        // Every full-batch flush fails while the hardware is busy; the queue
        // fills to its bound and no further.
        let mut tickets = Vec::new();
        for i in 0..cap + 20 {
            if let Ok(t) = svc.submit(vec![i as u8, (i >> 8) as u8], 1) {
                tickets.push(t);
            }
        }
        assert_eq!(tickets.len(), cap);
        assert!(
            svc.submit(b"more".to_vec(), 1).is_err(),
            "full queue refuses new messages"
        );
        // Ticks keep trying, each failing while the hardware is busy, and the
        // queue does not grow.
        let mut failures = 0;
        let mut signed = 0;
        for k in 0..200u64 {
            match svc.tick(5_000 + k) {
                Ok(n) => {
                    signed += n;
                    break;
                }
                Err(_) => failures += 1,
            }
        }
        assert!(failures > 0, "the busy hardware was retried");
        assert_eq!(
            signed, cap,
            "the whole queue is signed in one batch once the hardware works"
        );
        for t in tickets {
            t.wait(Duration::from_millis(100)).unwrap();
        }
        // And new messages are accepted and signed again.
        let t = svc.submit(b"after".to_vec(), 10_000).unwrap();
        svc.tick(20_000).unwrap();
        t.wait(Duration::from_millis(100)).unwrap();
    }
}
