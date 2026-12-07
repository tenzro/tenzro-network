//! What a stage runs: one layer range of one model for one session.
//!
//! The trait matches the engine's stage interface (embed, forward, logits,
//! rewind, reset, info), so an adapter over the engine is a thin wrapper. A
//! runner keeps the state (KV cache) of the session it serves; the server
//! gives it one session at a time.

use serde::{Deserialize, Serialize};

/// What a runner is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageInfo {
    /// The model.
    pub model_id: String,
    /// First layer of the range.
    pub layer_lo: u32,
    /// One past the last layer of the range.
    pub layer_hi: u32,
    /// Layers in the whole model.
    pub n_layers: u32,
    /// Width of a hidden state.
    pub hidden_dim: u32,
    /// Size of the vocabulary (logits per position).
    pub vocab: u32,
    /// Whether the range starts with the embedding (the first stage).
    pub has_embed: bool,
    /// Whether the range ends with the output head (the last stage).
    pub has_head: bool,
    /// Longest context the runner holds.
    pub ctx_max: u32,
}

/// A runner failure.
#[derive(Debug, Clone, thiserror::Error)]
#[error("runner: {0}")]
pub struct RunnerError(pub String);

/// One layer range of one model.
pub trait StageRunner: Send + 'static {
    /// What this runner is; constant.
    fn info(&self) -> StageInfo;

    /// Token ids to hidden states (`n x hidden_dim`). Only for a runner with
    /// `has_embed`.
    fn embed(&mut self, token_ids: &[u32]) -> Result<Vec<f32>, RunnerError>;

    /// Runs the layers over `hidden_in` (`n x hidden_dim`) for the positions
    /// starting at `pos0` and returns the hidden states of the same shape.
    /// The positions before `pos0` are those already run in this session.
    fn forward(&mut self, pos0: u32, hidden_in: &[f32]) -> Result<Vec<f32>, RunnerError>;

    /// The logits of one hidden row. Only for a runner with `has_head`.
    fn logits(&mut self, hidden_row: &[f32]) -> Result<Vec<f32>, RunnerError>;

    /// Forgets the positions from `pos` on.
    fn rewind(&mut self, pos: u32) -> Result<(), RunnerError>;

    /// Forgets everything.
    fn reset(&mut self) -> Result<(), RunnerError>;
}
