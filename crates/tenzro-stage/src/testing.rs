//! A deterministic runner and an in-process link, for tests of the stage
//! protocol, the chain and anything built on them. No model, no GPU, no
//! network.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;

use crate::error::StageError;
use crate::link::StageLink;
use crate::runner::{RunnerError, StageInfo, StageRunner};
use crate::server::StageServer;
use crate::wire::{Reply, Request, decode, encode};

/// A "model" whose layers are a fixed function of their input, the layer
/// index and the sum of the layer's earlier inputs (so, like attention, a
/// position depends on the whole prefix and a lost state shows). Cut into
/// ranges and chained, it gives exactly the result of one runner over all
/// layers.
pub struct FakeRunner {
    info: StageInfo,
    /// `sums[l][p]`: the running sum of layer `layer_lo + l`'s inputs up to
    /// and including position `p`.
    sums: Vec<Vec<Vec<f32>>>,
    compute: Duration,
}

impl FakeRunner {
    /// The layers `layer_lo..layer_hi` of a model of `n_layers`.
    pub fn new(
        model_id: &str,
        n_layers: u32,
        layer_lo: u32,
        layer_hi: u32,
        hidden_dim: u32,
        vocab: u32,
    ) -> Self {
        let n = (layer_hi - layer_lo) as usize;
        Self {
            info: StageInfo {
                model_id: model_id.to_string(),
                layer_lo,
                layer_hi,
                n_layers,
                hidden_dim,
                vocab,
                has_embed: layer_lo == 0,
                has_head: layer_hi == n_layers,
                ctx_max: 4096,
            },
            sums: vec![Vec::new(); n],
            compute: Duration::ZERO,
        }
    }

    /// Makes every forward call take `compute` of wall time.
    pub fn with_compute(mut self, compute: Duration) -> Self {
        self.compute = compute;
        self
    }

    /// A boxed runner for a range, for the server constructor.
    pub fn boxed(self) -> Box<dyn StageRunner> {
        Box::new(self)
    }
}

impl StageRunner for FakeRunner {
    fn info(&self) -> StageInfo {
        self.info.clone()
    }

    fn embed(&mut self, token_ids: &[u32]) -> Result<Vec<f32>, RunnerError> {
        let dim = self.info.hidden_dim as usize;
        let mut out = Vec::with_capacity(token_ids.len() * dim);
        for &t in token_ids {
            for d in 0..dim {
                let h = (u64::from(t) * 31 + d as u64 * 17) % 97;
                out.push(h as f32 / 97.0 - 0.5);
            }
        }
        Ok(out)
    }

    fn forward(&mut self, pos0: u32, hidden_in: &[f32]) -> Result<Vec<f32>, RunnerError> {
        let dim = self.info.hidden_dim as usize;
        if !hidden_in.len().is_multiple_of(dim) {
            return Err(RunnerError("input is not whole rows".into()));
        }
        if !self.compute.is_zero() {
            std::thread::sleep(self.compute);
        }
        let pos0 = pos0 as usize;
        let mut cur = hidden_in.to_vec();
        for (l, sums) in self.sums.iter_mut().enumerate() {
            if sums.len() != pos0 {
                return Err(RunnerError(format!(
                    "layer holds {} positions, asked for {pos0}",
                    sums.len()
                )));
            }
            let layer = self.info.layer_lo as usize + l;
            for row in cur.chunks_exact_mut(dim) {
                let mut acc = sums.last().cloned().unwrap_or_else(|| vec![0.0; dim]);
                for (a, v) in acc.iter_mut().zip(row.iter()) {
                    *a += *v;
                }
                for (v, a) in row.iter_mut().zip(acc.iter()) {
                    *v = (0.5 * *v + 0.125 * *a + 0.01 * (layer as f32 + 1.0)).clamp(-4.0, 4.0);
                }
                sums.push(acc);
            }
        }
        Ok(cur)
    }

    fn logits(&mut self, hidden_row: &[f32]) -> Result<Vec<f32>, RunnerError> {
        let dim = self.info.hidden_dim as usize;
        if hidden_row.len() != dim {
            return Err(RunnerError("a logits row has hidden_dim values".into()));
        }
        Ok((0..self.info.vocab as usize)
            .map(|v| {
                hidden_row
                    .iter()
                    .enumerate()
                    .map(|(d, h)| h * (((v * 13 + d * 7) % 29) as f32 / 29.0 - 0.5))
                    .sum()
            })
            .collect())
    }

    fn rewind(&mut self, pos: u32) -> Result<(), RunnerError> {
        for sums in &mut self.sums {
            sums.truncate(pos as usize);
        }
        Ok(())
    }

    fn reset(&mut self) -> Result<(), RunnerError> {
        self.rewind(0)
    }
}

/// The index of the largest value (first on a tie): greedy sampling.
pub fn argmax(logits: &[f32]) -> u32 {
    let mut best = 0usize;
    for (i, v) in logits.iter().enumerate() {
        if *v > logits[best] {
            best = i;
        }
    }
    best as u32
}

/// A link that calls a [`StageServer`] in this process as a caller named
/// `caller`, with a one-way delay on each direction and switches to take the
/// stage down.
pub struct InProcLink {
    server: Arc<StageServer>,
    caller: String,
    name: String,
    one_way: Duration,
    down: Arc<AtomicBool>,
    hang: Arc<AtomicBool>,
    calls: AtomicU64,
}

impl InProcLink {
    /// A link named `name` to `server`, calling as `caller`.
    pub fn new(name: &str, server: Arc<StageServer>, caller: &str, one_way: Duration) -> Self {
        Self {
            server,
            caller: caller.to_string(),
            name: name.to_string(),
            one_way,
            down: Arc::new(AtomicBool::new(false)),
            hang: Arc::new(AtomicBool::new(false)),
            calls: AtomicU64::new(0),
        }
    }

    /// The switch that makes every call fail as a refused connection.
    pub fn down_switch(&self) -> Arc<AtomicBool> {
        self.down.clone()
    }

    /// The switch that makes every call never answer.
    pub fn hang_switch(&self) -> Arc<AtomicBool> {
        self.hang.clone()
    }

    /// Calls made so far (including refused ones).
    pub fn calls(&self) -> u64 {
        self.calls.load(Ordering::Relaxed)
    }
}

#[async_trait]
impl StageLink for InProcLink {
    fn label(&self) -> String {
        self.name.clone()
    }

    async fn call(&self, request: &Request) -> Result<Reply, StageError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.down.load(Ordering::Relaxed) {
            return Err(StageError::Link("connection refused".into()));
        }
        if self.hang.load(Ordering::Relaxed) {
            std::future::pending::<()>().await;
        }
        let limit = self.server.max_request_bytes();
        let body = encode(request, usize::MAX >> 1)?;
        if body.len() > limit {
            // A real transport reads only up to the server's limit.
            return Err(StageError::Link("request above the stage's limit".into()));
        }
        tokio::time::sleep(self.one_way).await;
        if !self.server.admits(&self.caller) {
            return Err(StageError::Refused);
        }
        let reply = self.server.handle(&self.caller, &body).await;
        tokio::time::sleep(self.one_way).await;
        if self.down.load(Ordering::Relaxed) {
            return Err(StageError::Link("connection lost".into()));
        }
        decode(&reply, usize::MAX >> 1)
    }
}
