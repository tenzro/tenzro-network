//! The stage protocol: messages, their encoding and the output commitment.
//!
//! One message is one request on a fresh bidirectional stream of a
//! connection under [`ALPN_STAGE`]. The request is a little-endian `u32`
//! length and that many bytes of `bincode`; the reply is a little-endian
//! `u16` status (200 when the body is a [`Reply`], 403 when the caller is not
//! admitted) and the encoded [`Reply`]. The version is the ALPN: a change of
//! any type below is a new ALPN.
//!
//! Hidden states are `f32` little-endian, `n_tokens x hidden_dim` row-major.
//! A forward call carries a list of items so that a later version can run
//! the single tokens of several sessions in one call; today a server accepts
//! exactly one item.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::StageError;
use crate::runner::StageInfo;

/// The protocol of a stage server.
pub const ALPN_STAGE: &[u8] = b"tenzro/stage/1";

/// Domain tag of the output commitment.
pub const COMMIT_DOMAIN: &[u8] = b"tenzro/stage/commit/1";

/// Room for everything in a message that is not payload.
pub const ENVELOPE_BYTES: usize = 4096;

/// A session: chosen by the coordinator, unique per generation.
pub type SessionId = [u8; 16];

/// What a stage reads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Input {
    /// Token ids, for the stage that holds the embedding.
    Tokens(Vec<u32>),
    /// Hidden states of the previous stage, `f32` little-endian.
    Hidden(Vec<u8>),
}

/// What the coordinator wants back from a forward call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Want {
    /// The hidden states of every position.
    Hidden,
    /// The logits of the last position (stage with the output head only).
    Logits,
    /// Nothing but the commitment: the stage keeps its state and returns no
    /// payload (a prefill chunk whose logits nobody needs).
    Nothing,
}

/// One chunk of one session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForwardItem {
    /// The session.
    pub session_id: SessionId,
    /// Chosen by the coordinator, echoed in the result.
    pub chunk_id: u64,
    /// Position of the first token of the chunk.
    pub pos0: u32,
    /// Tokens in the chunk.
    pub n_tokens: u32,
    /// The chunk's input.
    pub input: Input,
    /// What to return.
    pub want: Want,
}

/// A request to a stage server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Request {
    /// Start a session on the layer range `layer_lo..layer_hi` of `model_id`.
    Open {
        /// The session.
        session_id: SessionId,
        /// The model the coordinator expects.
        model_id: String,
        /// First layer.
        layer_lo: u32,
        /// One past the last layer.
        layer_hi: u32,
        /// Context length the session needs.
        ctx: u32,
    },
    /// Run chunks through the stage's layers.
    Forward {
        /// Chunks; exactly one today.
        items: Vec<ForwardItem>,
    },
    /// Drop the state of positions `pos..`.
    Rewind {
        /// The session.
        session_id: SessionId,
        /// First position to forget.
        pos: u32,
    },
    /// Forget everything but keep the session.
    Reset {
        /// The session.
        session_id: SessionId,
    },
    /// End the session and free its runner.
    Close {
        /// The session.
        session_id: SessionId,
    },
}

/// What a forward call returns for one chunk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResultItem {
    /// The chunk's id.
    pub chunk_id: u64,
    /// The payload asked for; empty for [`Want::Nothing`].
    pub payload: Vec<u8>,
    /// What `payload` is.
    pub kind: Want,
    /// [`commitment`] of the stage's output for the chunk.
    pub commitment: [u8; 32],
    /// Microseconds the stage spent computing the chunk.
    pub compute_us: u64,
}

/// Why a request failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    /// The message does not decode or contradicts the stage's range.
    BadRequest,
    /// No such session for this caller.
    UnknownSession,
    /// Every runner of the stage serves a session.
    Busy,
    /// The model id differs.
    WrongModel,
    /// The layer range differs.
    WrongRange,
    /// `pos0` is not the next position of the session.
    PositionMismatch,
    /// A message or chunk above a limit.
    TooLarge,
    /// The runner did not finish within the call timeout.
    Timeout,
    /// The runner failed.
    Runner,
    /// A feature this version does not have.
    Unsupported,
}

/// A stage server's reply.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Reply {
    /// A session is open on a runner described by `info`.
    Opened {
        /// The runner's description.
        info: StageInfo,
    },
    /// Results of a forward call, in item order.
    Results {
        /// One per item.
        items: Vec<ResultItem>,
    },
    /// Rewind, reset or close done.
    Done,
    /// The request failed.
    Error {
        /// The class of failure.
        code: ErrorCode,
        /// For people.
        message: String,
    },
}

fn options(limit: usize) -> impl bincode::Options {
    use bincode::Options;
    bincode::DefaultOptions::new()
        .with_limit(limit as u64)
        .with_fixint_encoding()
        .reject_trailing_bytes()
}

/// Encodes a message, refusing one above `limit` bytes.
pub fn encode<T: Serialize>(message: &T, limit: usize) -> Result<Vec<u8>, StageError> {
    use bincode::Options;
    options(limit)
        .serialize(message)
        .map_err(|e| StageError::Protocol(format!("encode: {e}")))
}

/// Decodes a message of at most `limit` bytes; trailing bytes are an error.
pub fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8], limit: usize) -> Result<T, StageError> {
    use bincode::Options;
    if bytes.len() > limit {
        return Err(StageError::Protocol(format!(
            "message of {} bytes exceeds {limit}",
            bytes.len()
        )));
    }
    options(limit)
        .deserialize(bytes)
        .map_err(|e| StageError::Protocol(format!("decode: {e}")))
}

/// `f32` values as little-endian bytes.
pub fn f32s_to_bytes(values: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(values.len() * 4);
    for v in values {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

/// Little-endian bytes as `f32` values; `None` unless the length is a
/// multiple of four.
pub fn bytes_to_f32s(bytes: &[u8]) -> Option<Vec<f32>> {
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    Some(
        bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| f32::from_le_bytes(*c))
            .collect(),
    )
}

/// The commitment to a stage's output: SHA-256 over the domain tag, the model
/// id, the layer range, the position and token count of the chunk, and the
/// output. The output is the hidden states the layers produced, followed by
/// the logits when they were asked for (`logits` empty otherwise). It does
/// not depend on the session, so a verifier can recompute it from the stage's
/// input alone.
pub fn commitment(
    model_id: &str,
    layer_lo: u32,
    layer_hi: u32,
    pos0: u32,
    n_tokens: u32,
    hidden: &[u8],
    logits: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(COMMIT_DOMAIN);
    h.update((model_id.len() as u64).to_le_bytes());
    h.update(model_id.as_bytes());
    h.update(layer_lo.to_le_bytes());
    h.update(layer_hi.to_le_bytes());
    h.update(pos0.to_le_bytes());
    h.update(n_tokens.to_le_bytes());
    h.update((hidden.len() as u64).to_le_bytes());
    h.update(hidden);
    h.update((logits.len() as u64).to_le_bytes());
    h.update(logits);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_round_trip_and_trailing_bytes_are_refused() {
        let req = Request::Forward {
            items: vec![ForwardItem {
                session_id: [7; 16],
                chunk_id: 3,
                pos0: 5,
                n_tokens: 2,
                input: Input::Tokens(vec![1, 2]),
                want: Want::Logits,
            }],
        };
        let bytes = encode(&req, 1024).unwrap();
        assert_eq!(decode::<Request>(&bytes, 1024).unwrap(), req);
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(decode::<Request>(&extra, 1024).is_err());
        assert!(decode::<Request>(&bytes, bytes.len() - 1).is_err());
        assert!(encode(&req, 4).is_err());
    }

    #[test]
    fn floats_round_trip_and_the_commitment_binds_every_field() {
        let v = [1.5f32, -2.0, 0.0];
        assert_eq!(bytes_to_f32s(&f32s_to_bytes(&v)).unwrap(), v);
        assert!(bytes_to_f32s(&[0; 5]).is_none());
        let base = commitment("m", 0, 4, 0, 1, b"abcd", b"");
        assert_ne!(base, commitment("n", 0, 4, 0, 1, b"abcd", b""));
        assert_ne!(base, commitment("m", 1, 4, 0, 1, b"abcd", b""));
        assert_ne!(base, commitment("m", 0, 5, 0, 1, b"abcd", b""));
        assert_ne!(base, commitment("m", 0, 4, 1, 1, b"abcd", b""));
        assert_ne!(base, commitment("m", 0, 4, 0, 2, b"abcd", b""));
        assert_ne!(base, commitment("m", 0, 4, 0, 1, b"abce", b""));
        assert_ne!(base, commitment("m", 0, 4, 0, 1, b"abc", b"d"));
        assert_eq!(base, commitment("m", 0, 4, 0, 1, b"abcd", b""));
    }
}
