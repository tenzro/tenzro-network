//! A [`StageRunner`] over the ds4 engine's layer-range stage.
//!
//! Compiled with the cargo feature `ds4` (CPU build of ds4) or `ds4-cuda`.
//! ds4 holds a process-wide lock, so a process runs ONE ds4 stage: give the
//! [`StageServer`](crate::StageServer) a pool of exactly this one runner.
//!
//! ds4 numbers a range by its inclusive last layer; this crate by one past it.
//! The adapter converts: ds4 `lo..=hi` is `layer_lo = lo`, `layer_hi = hi + 1`.

use std::path::Path;

use praecise_runtime::ds4::StageRunner as Ds4Runner;
use praecise_runtime::ds4::native::{Ds4Stage, OpenOptions};

use crate::error::StageError;
use crate::runner::{RunnerError, StageInfo, StageRunner};

/// A ds4 stage as a [`StageRunner`]. Generic over ds4's own runner trait so
/// that its fake can stand in for the engine in tests.
pub struct Ds4StageRunner<S> {
    stage: S,
    info: StageInfo,
    max_tokens: u32,
}

impl<S: Ds4Runner + Send + 'static> Ds4StageRunner<S> {
    /// Wraps `stage`, serving model `model_id` with contexts up to `ctx_max`.
    pub fn new(stage: S, model_id: &str, ctx_max: u32) -> Self {
        let i = stage.info();
        let info = StageInfo {
            model_id: model_id.to_string(),
            layer_lo: i.lo,
            layer_hi: i.hi + 1,
            n_layers: i.n_layer,
            hidden_dim: i.hidden as u32,
            vocab: i.vocab as u32,
            has_embed: i.has_embedding,
            has_head: i.has_head,
            ctx_max,
        };
        Self {
            stage,
            info,
            max_tokens: i.max_tokens,
        }
    }

    /// Most rows one forward call takes: the server's chunk limit must not
    /// exceed it.
    pub fn max_tokens(&self) -> u32 {
        self.max_tokens
    }
}

impl Ds4StageRunner<Ds4Stage> {
    /// Opens the GGUF at `model` (a slice holding layers `lo..=hi`, or the
    /// whole model) as a stage.
    pub fn open(
        model: &Path,
        lo: u32,
        hi_inclusive: u32,
        options: &OpenOptions,
        model_id: &str,
    ) -> Result<Self, StageError> {
        let stage = Ds4Stage::open_with(model, lo, hi_inclusive, options)
            .map_err(|e| StageError::Config(format!("opening the ds4 stage: {e}")))?;
        Ok(Self::new(stage, model_id, options.context_size))
    }
}

fn err(e: impl std::fmt::Display) -> RunnerError {
    RunnerError(e.to_string())
}

impl<S: Ds4Runner + Send + 'static> StageRunner for Ds4StageRunner<S> {
    fn info(&self) -> StageInfo {
        self.info.clone()
    }

    fn embed(&mut self, token_ids: &[u32]) -> Result<Vec<f32>, RunnerError> {
        let tokens: Vec<i32> = token_ids
            .iter()
            .map(|t| i32::try_from(*t))
            .collect::<Result<_, _>>()
            .map_err(err)?;
        self.stage.embed(&tokens).map_err(err)
    }

    fn forward(&mut self, pos0: u32, hidden_in: &[f32]) -> Result<Vec<f32>, RunnerError> {
        self.stage.forward(pos0, hidden_in).map_err(err)
    }

    fn logits(&mut self, hidden_row: &[f32]) -> Result<Vec<f32>, RunnerError> {
        self.stage.logits(hidden_row).map_err(err)
    }

    fn rewind(&mut self, pos: u32) -> Result<(), RunnerError> {
        self.stage.rewind(pos).map_err(err)
    }

    fn reset(&mut self) -> Result<(), RunnerError> {
        self.stage.reset();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use praecise_runtime::ds4::FakeStage;

    use super::*;
    use crate::policy::AllowList;
    use crate::server::{StageLimits, StageServer};
    use crate::wire::{ForwardItem, Input, Reply, Request, Want, decode, encode};

    #[test]
    fn the_range_is_converted_and_the_shape_carried_over() {
        let r = Ds4StageRunner::new(FakeStage::new(10, 11).unwrap(), "ergo", 512);
        let i = r.info();
        assert_eq!((i.layer_lo, i.layer_hi), (10, 12));
        assert!(!i.has_embed && !i.has_head);
        assert_eq!(
            (i.model_id.as_str(), i.hidden_dim, i.ctx_max),
            ("ergo", 16, 512)
        );
        let whole = Ds4StageRunner::new(FakeStage::new(0, 63).unwrap(), "ergo", 512);
        assert!(whole.info().has_embed && whole.info().has_head);
        assert_eq!(whole.info().layer_hi, whole.info().n_layers);
    }

    #[tokio::test]
    async fn a_server_over_the_adapter_runs_tokens_to_logits() {
        let runner = Ds4StageRunner::new(FakeStage::new(0, 63).unwrap(), "ergo", 64);
        let vocab = runner.info().vocab as usize;
        let limits = StageLimits {
            max_chunk_tokens: runner.max_tokens().min(8),
            ..StageLimits::default()
        };
        let server = StageServer::new(
            vec![Box::new(runner)],
            Arc::new(AllowList::new(["c"])),
            limits,
        )
        .unwrap();
        let ask = |r: Request| {
            let server = &server;
            async move {
                let bytes = server.handle("c", &encode(&r, 1 << 24).unwrap()).await;
                decode::<Reply>(&bytes, 1 << 26).unwrap()
            }
        };
        let open = Request::Open {
            session_id: [1; 16],
            model_id: "ergo".into(),
            layer_lo: 0,
            layer_hi: 64,
            ctx: 64,
        };
        assert!(matches!(ask(open).await, Reply::Opened { .. }));
        let fwd = Request::Forward {
            items: vec![ForwardItem {
                session_id: [1; 16],
                chunk_id: 0,
                pos0: 0,
                n_tokens: 2,
                input: Input::Tokens(vec![1, 2]),
                want: Want::Logits,
            }],
        };
        let Reply::Results { items } = ask(fwd).await else {
            panic!("forward failed");
        };
        assert_eq!(items[0].payload.len(), vocab * 4);
    }
}
