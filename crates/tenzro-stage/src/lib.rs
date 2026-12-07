//! Layer-pipeline serving of one large model across Tenzro nodes.
//!
//! A model is cut into contiguous layer ranges; each range is a *stage* on a
//! node that holds those layers resident. A generation runs through the
//! stages in order: the first embeds the tokens, each stage turns the
//! hidden states of the previous one into its own, and the last returns the
//! logits. Hidden states travel as `f32` (n_tokens x hidden_dim x 4 bytes;
//! 32 KB per token for an 8192-wide model), because that is what was
//! verified to give results identical to the whole model.
//!
//! * [`wire`]: the protocol under the ALPN `tenzro/stage/1`, and the output
//!   commitment.
//! * [`runner`]: [`StageRunner`], what a stage computes with. An adapter over
//!   an inference engine implements it.
//! * [`server`]: [`StageServer`], one range of one model for admitted
//!   callers ([`policy`]).
//! * [`link`]: how the coordinator reaches a stage ([`IrohLink`]).
//! * [`chain`]: [`Chain`], the coordinator: chunked pipelined prefill, decode,
//!   many sessions, replica takeover by replay, the commitment chain.
//! * [`plan`]: layer split and stage order from the cluster substrate.
//! * [`testing`]: a deterministic runner and an in-process link.

pub mod bench;
pub mod chain;
#[cfg(feature = "ds4")]
pub mod ds4;
pub mod error;
pub mod link;
pub mod plan;
pub mod policy;
pub mod runner;
pub mod server;
pub mod testing;
pub mod wire;

pub use chain::{
    Chain, ChainConfig, ChainEntry, GenParams, Generation, HopTiming, Job, Phase, Replacement,
    Sampler, SegmentRun, SlotSpec, StepTiming, chain_digest,
};
pub use error::StageError;
pub use link::{IrohLink, StageLink};
pub use plan::{ChainPlan, ModelShape, NodeSpec, SplitMode, StagePlan, plan_chain, split_layers};
pub use policy::{AllowList, CallerPolicy, ClusterPolicy, DenyAll};
pub use runner::{RunnerError, StageInfo, StageRunner};
pub use server::{StageLimits, StageServer};
pub use wire::ALPN_STAGE;
