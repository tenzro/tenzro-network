//! Native Ergo serving: a model file in the ds4 layout is served in this
//! process by the Praecise engine's ds4 backend, not through an operator
//! connector.
//!
//! The backend holds one model and one session and runs one request at a
//! time: a request made while another runs is refused with
//! [`ModelError::Busy`], which the node answers as it answers any full model.
//! The runtime's generation entry points reach it through [`Ds4Session`], so
//! a fake core stands in for ds4 in tests.
//!
//! ds4 takes a chat turn (an optional system prompt and one user prompt) and
//! applies the model's own chat template. Earlier turns of a conversation are
//! written into the user prompt as a transcript; tool definitions and tool
//! calls are refused.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use praecise_runtime::backend::Backend;
use praecise_runtime::ds4::{Ds4Core, Ds4Engine, Ds4Error, Ds4Output, Ds4Request, Finish};

use crate::chat::{ChatMessage, GenerationConfig, InferenceResult, StopReason};
use crate::error::{ModelError, Result};
use crate::traffic::Refusal;

/// How long a refused caller is told to wait. A reply from this model takes
/// minutes.
const RETRY_AFTER: Duration = Duration::from_secs(30);

/// Set when a ds4 open fails. ds4 abandons the process-wide state a failed
/// open leaves behind, so every later open in this process fails too: the
/// node has to be restarted before this backend serves again.
static FAILED_OPEN: AtomicBool = AtomicBool::new(false);

/// Whether a ds4 open failed in this process and the node must be restarted
/// before it can serve a ds4 model.
#[must_use]
pub fn restart_required() -> bool {
    FAILED_OPEN.load(Ordering::Relaxed)
}

/// Add the field a node's status carries for this backend: whether the node
/// must be restarted before ds4 can open again. A node reports it only when
/// built with the `ds4` feature.
pub fn insert_status(map: &mut serde_json::Map<String, serde_json::Value>, restart_required: bool) {
    map.insert("ds4_restart_required".into(), restart_required.into());
}

/// Record a failed open. See [`restart_required`].
pub(crate) fn mark_failed_open() {
    FAILED_OPEN.store(true, Ordering::Relaxed);
}

/// Clear the failed-open mark. Only a test does this: a real node restarts.
#[cfg(test)]
pub(crate) fn clear_failed_open() {
    FAILED_OPEN.store(false, Ordering::Relaxed);
}

/// Whether the file at `path` is in the ds4 layout: [`Backend::Ds4`] serves
/// it. A file that cannot be read as GGUF is not.
#[must_use]
pub fn is_ds4_file(path: &Path) -> bool {
    praecise_runtime::ds4::select_backend(path).is_ok_and(|b| b == Backend::Ds4)
}

/// One ds4 model and its session, as the runtime drives it.
pub trait Ds4Session: Send + Sync {
    /// Run `request`, passing each piece of reply text to `on_text`. Setting
    /// `cancel` stops the prefill or the next step.
    ///
    /// # Errors
    /// [`Ds4Error::Busy`] while another request runs; ds4's own failures.
    fn run(
        &self,
        request: &Ds4Request,
        cancel: &AtomicBool,
        on_text: &mut dyn FnMut(&str),
    ) -> std::result::Result<Ds4Output, Ds4Error>;
}

impl<C: Ds4Core> Ds4Session for Ds4Engine<C> {
    fn run(
        &self,
        request: &Ds4Request,
        cancel: &AtomicBool,
        on_text: &mut dyn FnMut(&str),
    ) -> std::result::Result<Ds4Output, Ds4Error> {
        self.generate(request, cancel, |piece| on_text(piece))
    }
}

/// A ds4 error in the node's terms.
pub(crate) fn map_error(e: Ds4Error) -> ModelError {
    match e {
        Ds4Error::Busy => ModelError::Busy(Refusal::AtCapacity {
            in_flight: 1,
            limit: 1,
            retry_after_ms: u64::try_from(RETRY_AFTER.as_millis()).unwrap_or(u64::MAX),
        }),
        Ds4Error::BudgetTooSmall { budget, needed } => ModelError::InsufficientMemory {
            model_id: "ds4".to_string(),
            required_mb: needed / 1_048_576,
            available_mb: budget / 1_048_576,
        },
        other => ModelError::InferenceError(other.to_string()),
    }
}

/// The system prompt and user prompt of a chat turn.
///
/// # Errors
/// Tool definitions, tool messages, or a conversation that does not end with a
/// user message.
pub(crate) fn turn_from_messages(
    messages: &[ChatMessage],
    has_tools: bool,
) -> Result<(Option<String>, String)> {
    if has_tools {
        return Err(ModelError::InferenceError(
            "the ds4 engine does not take tool definitions".to_string(),
        ));
    }
    let mut system: Vec<&str> = Vec::new();
    let mut turns: Vec<&ChatMessage> = Vec::new();
    for m in messages {
        match m.role.as_str() {
            "system" | "developer" => system.push(m.content.as_str()),
            "user" | "assistant" => {
                if m.tool_calls.is_some() {
                    return Err(ModelError::InferenceError(
                        "the ds4 engine does not take tool calls".to_string(),
                    ));
                }
                turns.push(m);
            }
            other => {
                return Err(ModelError::InferenceError(format!(
                    "the ds4 engine does not take {other} messages"
                )));
            }
        }
    }
    let Some(last) = turns.last().filter(|m| m.role == "user") else {
        return Err(ModelError::InferenceError(
            "a ds4 chat turn must end with a user message".to_string(),
        ));
    };
    let system = (!system.is_empty()).then(|| system.join("\n\n"));
    let prompt = if turns.len() == 1 {
        last.content.clone()
    } else {
        // earlier turns as a transcript, then the question
        let mut out = String::new();
        for m in &turns[..turns.len() - 1] {
            let who = if m.role == "user" {
                "User"
            } else {
                "Assistant"
            };
            out.push_str(who);
            out.push_str(": ");
            out.push_str(&m.content);
            out.push_str("\n\n");
        }
        out.push_str("User: ");
        out.push_str(&last.content);
        out
    };
    Ok((system, prompt))
}

/// Sends reply text on, holding back what may still turn out to be the start
/// of a stop sequence, and ends the reply at the first stop sequence.
struct Emitter {
    stop: Vec<String>,
    hold: usize,
    text: String,
    sent: usize,
    ended_by_stop: bool,
    tx: Option<tokio::sync::mpsc::Sender<String>>,
    receiver_gone: bool,
}

impl Emitter {
    fn new(stop: &[String], tx: Option<tokio::sync::mpsc::Sender<String>>) -> Self {
        let stop: Vec<String> = stop.iter().filter(|s| !s.is_empty()).cloned().collect();
        let hold = stop.iter().map(String::len).max().map_or(0, |n| n - 1);
        Self {
            stop,
            hold,
            text: String::new(),
            sent: 0,
            ended_by_stop: false,
            tx,
            receiver_gone: false,
        }
    }

    /// Take a piece. True while generation should go on.
    fn push(&mut self, piece: &str) -> bool {
        if self.ended_by_stop {
            return false;
        }
        self.text.push_str(piece);
        let at = self
            .stop
            .iter()
            .filter_map(|s| self.text.find(s.as_str()))
            .min();
        if let Some(at) = at {
            self.text.truncate(at);
            self.ended_by_stop = true;
        }
        let mut end = if self.ended_by_stop {
            self.text.len()
        } else {
            self.text.len().saturating_sub(self.hold)
        };
        while !self.text.is_char_boundary(end) {
            end -= 1;
        }
        self.release(end);
        !self.ended_by_stop && !self.receiver_gone
    }

    fn release(&mut self, end: usize) {
        if end <= self.sent {
            return;
        }
        let gone = self.tx.as_ref().is_some_and(|tx| {
            tx.blocking_send(self.text[self.sent..end].to_string())
                .is_err()
        });
        if gone {
            self.receiver_gone = true;
        }
        self.sent = end;
    }

    /// The reply is over: send what was held back.
    fn finish(&mut self) {
        self.release(self.text.len());
    }
}

/// Run one request on `session` and return it as the node's result. Blocking:
/// the caller runs it on a blocking thread. `cancel` stops the request; so
/// does a streaming receiver that has gone away.
///
/// # Errors
/// [`ModelError::Busy`] while another request runs; the engine's failures.
pub(crate) fn run_blocking(
    session: &dyn Ds4Session,
    system: Option<String>,
    prompt: String,
    config: &GenerationConfig,
    token_tx: Option<tokio::sync::mpsc::Sender<String>>,
    cancel: &AtomicBool,
) -> Result<InferenceResult> {
    let defaults = Ds4Request::default();
    #[allow(clippy::cast_possible_truncation)]
    let request = Ds4Request {
        system,
        prompt,
        max_tokens: config.max_tokens,
        temperature: config.temperature as f32,
        top_p: config.top_p as f32,
        min_p: config.min_p.map_or(defaults.min_p, |p| p as f32),
        seed: config.seed,
    };
    let mut emitter = Emitter::new(&config.stop, token_tx);
    let out = session
        .run(&request, cancel, &mut |piece| {
            if !emitter.push(piece) {
                cancel.store(true, Ordering::Relaxed);
            }
        })
        .map_err(map_error)?;
    emitter.finish();
    let stop_reason = if emitter.ended_by_stop {
        StopReason::StopSequence
    } else {
        match out.finish {
            Finish::Stop => StopReason::Eos,
            Finish::Length => StopReason::Length,
            Finish::Cancelled => StopReason::Preempted,
        }
    };
    let saturate = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    let total_secs = out.prefill_secs + out.decode_secs;
    Ok(InferenceResult {
        text: emitter.text,
        thinking: None,
        input_tokens: saturate(out.prompt_tokens),
        output_tokens: saturate(out.completion_tokens),
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        generation_time_ms: (total_secs * 1000.0) as u64,
        tokens_per_second: out.decode_tokens_per_second(),
        stop_reason,
        commitment: None,
        cached_tokens: 0,
        forward_positions: None,
        denoise_steps: None,
        tool_calls: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// A core whose reply is scripted: one token per piece of `reply`.
    struct Fake {
        reply: Vec<&'static str>,
        at: usize,
        pos: usize,
        fail_prefill: bool,
        gate: Option<Arc<std::sync::Barrier>>,
    }

    impl Fake {
        fn new(reply: &[&'static str]) -> Self {
            Self {
                reply: reply.to_vec(),
                at: 0,
                pos: 0,
                fail_prefill: false,
                gate: None,
            }
        }
    }

    impl Ds4Core for Fake {
        fn encode_chat(
            &mut self,
            system: Option<&str>,
            prompt: &str,
        ) -> praecise_runtime::ds4::Result<Vec<i32>> {
            let n = system.map_or(0, str::len) + prompt.len();
            Ok(vec![1; n])
        }
        fn prefill(
            &mut self,
            tokens: &[i32],
            cancel: &AtomicBool,
        ) -> praecise_runtime::ds4::Result<praecise_runtime::ds4::Prefill> {
            if self.fail_prefill {
                return Err(Ds4Error::Engine("prefill failed".into()));
            }
            if let Some(g) = &self.gate {
                g.wait(); // the request is running
                g.wait(); // the test has made its second request
            }
            self.pos = tokens.len();
            Ok(if cancel.load(Ordering::Relaxed) {
                praecise_runtime::ds4::Prefill::Cancelled
            } else {
                praecise_runtime::ds4::Prefill::Done
            })
        }
        fn sample(&mut self, _: f32, _: f32, _: f32, _: &mut u64) -> i32 {
            i32::try_from(self.at).unwrap()
        }
        fn eval(&mut self, _: i32) -> praecise_runtime::ds4::Result<()> {
            self.at += 1;
            self.pos += 1;
            Ok(())
        }
        fn is_stop(&self, token: i32) -> bool {
            usize::try_from(token).unwrap() >= self.reply.len()
        }
        fn token_bytes(&self, token: i32) -> Vec<u8> {
            self.reply[usize::try_from(token).unwrap()]
                .as_bytes()
                .to_vec()
        }
        fn position(&self) -> usize {
            self.pos
        }
        fn capacity(&self) -> usize {
            4096
        }
    }

    fn config() -> GenerationConfig {
        GenerationConfig {
            max_tokens: 64,
            ..GenerationConfig::default()
        }
    }

    fn msg(role: &str, content: &str) -> ChatMessage {
        ChatMessage {
            role: role.into(),
            content: content.into(),
            ..ChatMessage::default()
        }
    }

    #[test]
    fn reply_counts_prompt_and_completion_tokens() {
        let engine = Ds4Engine::new(Fake::new(&["Lis", "bon"]));
        let r = run_blocking(
            &engine,
            None,
            "Capital?".into(),
            &config(),
            None,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(r.text, "Lisbon");
        assert_eq!(r.input_tokens, 8);
        assert_eq!(r.output_tokens, 2);
        assert_eq!(r.stop_reason, StopReason::Eos);
    }

    #[test]
    fn streaming_sends_every_piece_and_the_total_matches() {
        let engine = Ds4Engine::new(Fake::new(&["a", "b", "c"]));
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let r = run_blocking(
            &engine,
            None,
            "x".into(),
            &config(),
            Some(tx),
            &AtomicBool::new(false),
        )
        .unwrap();
        let mut got = String::new();
        let mut chunks = 0;
        while let Ok(p) = rx.try_recv() {
            got.push_str(&p);
            chunks += 1;
        }
        assert_eq!(got, "abc");
        assert_eq!(chunks, 3);
        assert_eq!(r.text, "abc");
    }

    #[test]
    fn a_stop_sequence_ends_the_reply_and_never_reaches_the_stream() {
        let engine = Ds4Engine::new(Fake::new(&["one ", "ST", "OP two"]));
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let mut cfg = config();
        cfg.stop = vec!["STOP".into()];
        let r = run_blocking(
            &engine,
            None,
            "x".into(),
            &cfg,
            Some(tx),
            &AtomicBool::new(false),
        )
        .unwrap();
        let mut got = String::new();
        while let Ok(p) = rx.try_recv() {
            got.push_str(&p);
        }
        assert_eq!(got, "one ");
        assert_eq!(r.text, "one ");
        assert_eq!(r.stop_reason, StopReason::StopSequence);
    }

    #[test]
    fn a_closed_stream_cancels_the_request() {
        let engine = Ds4Engine::new(Fake::new(&["a"; 50]));
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx);
        let cancel = AtomicBool::new(false);
        let r = run_blocking(&engine, None, "x".into(), &config(), Some(tx), &cancel).unwrap();
        assert!(cancel.load(Ordering::Relaxed));
        assert!(r.output_tokens < 50);
    }

    #[test]
    fn cancel_before_prefill_returns_preempted_with_no_text() {
        let engine = Ds4Engine::new(Fake::new(&["a", "b"]));
        let cancel = AtomicBool::new(true);
        let r = run_blocking(&engine, None, "x".into(), &config(), None, &cancel).unwrap();
        assert_eq!(r.stop_reason, StopReason::Preempted);
        assert_eq!(r.output_tokens, 0);
        assert!(r.text.is_empty());
    }

    #[test]
    fn a_second_request_while_one_runs_is_busy() {
        let gate = Arc::new(std::sync::Barrier::new(2));
        let mut core = Fake::new(&["a"]);
        core.gate = Some(Arc::clone(&gate));
        let engine = Arc::new(Ds4Engine::new(core));
        let first = {
            let engine = Arc::clone(&engine);
            std::thread::spawn(move || {
                run_blocking(
                    &*engine,
                    None,
                    "x".into(),
                    &config(),
                    None,
                    &AtomicBool::new(false),
                )
            })
        };
        gate.wait(); // the first request is inside the engine
        let second = run_blocking(
            &*engine,
            None,
            "y".into(),
            &config(),
            None,
            &AtomicBool::new(false),
        );
        match second {
            Err(ModelError::Busy(r)) => assert!(r.retry_after_ms() >= 1000),
            other => panic!("expected Busy, got {other:?}"),
        }
        gate.wait();
        assert!(first.join().unwrap().is_ok());
    }

    #[test]
    fn an_engine_failure_is_an_inference_error() {
        let mut core = Fake::new(&["a"]);
        core.fail_prefill = true;
        let engine = Ds4Engine::new(core);
        let e = run_blocking(
            &engine,
            None,
            "x".into(),
            &config(),
            None,
            &AtomicBool::new(false),
        )
        .unwrap_err();
        assert!(matches!(e, ModelError::InferenceError(m) if m.contains("prefill failed")));
    }

    #[test]
    fn messages_become_a_system_prompt_and_a_user_prompt() {
        let (s, p) =
            turn_from_messages(&[msg("system", "Be brief."), msg("user", "Hi")], false).unwrap();
        assert_eq!(s.as_deref(), Some("Be brief."));
        assert_eq!(p, "Hi");
        let (s, p) = turn_from_messages(
            &[msg("user", "a"), msg("assistant", "b"), msg("user", "c")],
            false,
        )
        .unwrap();
        assert!(s.is_none());
        assert_eq!(p, "User: a\n\nAssistant: b\n\nUser: c");
    }

    #[test]
    fn tools_and_odd_conversations_are_refused() {
        assert!(turn_from_messages(&[msg("user", "x")], true).is_err());
        assert!(turn_from_messages(&[msg("tool", "x")], false).is_err());
        assert!(turn_from_messages(&[msg("user", "x"), msg("assistant", "y")], false).is_err());
        assert!(turn_from_messages(&[], false).is_err());
    }

    #[test]
    fn the_status_says_whether_ds4_needs_a_restart() {
        let mut map = serde_json::Map::new();
        insert_status(&mut map, false);
        assert_eq!(map["ds4_restart_required"], serde_json::Value::Bool(false));
        insert_status(&mut map, true);
        assert_eq!(map["ds4_restart_required"], serde_json::Value::Bool(true));
    }

    #[test]
    fn a_failed_open_marks_the_node_for_restart() {
        clear_failed_open();
        assert!(!restart_required());
        mark_failed_open();
        assert!(restart_required());
        clear_failed_open();
    }
}
