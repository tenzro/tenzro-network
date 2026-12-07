//! Errors of the stage crate.

use crate::wire::ErrorCode;

/// What went wrong in a stage call or a chain.
#[derive(Debug, Clone, thiserror::Error)]
pub enum StageError {
    /// The transport failed: dial, stream, read or write.
    #[error("link: {0}")]
    Link(String),
    /// The stage server does not admit this caller.
    #[error("the stage refused this caller")]
    Refused,
    /// The stage answered with an error.
    #[error("stage error {code:?}: {message}")]
    Remote {
        /// The class of failure.
        code: ErrorCode,
        /// For people.
        message: String,
    },
    /// A message that does not decode, or a reply of the wrong kind.
    #[error("protocol: {0}")]
    Protocol(String),
    /// A call did not finish in time.
    #[error("timed out: {0}")]
    Timeout(String),
    /// A chain that cannot work as configured.
    #[error("configuration: {0}")]
    Config(String),
    /// Every candidate of a stage has failed.
    #[error("no replica left for stage {slot}")]
    NoReplica {
        /// Index of the stage in the chain.
        slot: usize,
    },
    /// A stage cannot be placed.
    #[error("placement: {0}")]
    Placement(String),
}

impl StageError {
    /// Whether another candidate (or a rebuilt session) may succeed where
    /// this call failed. Errors about the request itself never are.
    pub fn is_stage_failure(&self) -> bool {
        match self {
            Self::Link(_) | Self::Timeout(_) | Self::Refused | Self::Protocol(_) => true,
            Self::Remote { code, .. } => matches!(
                code,
                ErrorCode::UnknownSession | ErrorCode::Timeout | ErrorCode::Runner
            ),
            _ => false,
        }
    }
}
