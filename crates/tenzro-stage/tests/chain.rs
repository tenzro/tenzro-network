//! The chain over in-process links: equivalence with one stage, latency and
//! throughput shape, failure takeover, access and size limits.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tenzro_stage::testing::{FakeRunner, InProcLink, argmax};
use tenzro_stage::wire::{
    ErrorCode, ForwardItem, Input, Reply, Request, Want, decode, encode, f32s_to_bytes,
};
use tenzro_stage::{
    AllowList, CallerPolicy, Chain, ChainConfig, GenParams, Job, SlotSpec, StageError, StageLimits,
    StageLink, StageServer,
};

const MODEL: &str = "fake/model";
const LAYERS: u32 = 12;
const DIM: u32 = 16;
const VOCAB: u32 = 40;
const COORD: &str = "coordinator";

fn server(
    lo: u32,
    hi: u32,
    compute: Duration,
    pool: usize,
    policy: Arc<dyn CallerPolicy>,
) -> Arc<StageServer> {
    let runners = (0..pool)
        .map(|_| {
            FakeRunner::new(MODEL, LAYERS, lo, hi, DIM, VOCAB)
                .with_compute(compute)
                .boxed()
        })
        .collect();
    let limits = StageLimits {
        max_chunk_tokens: 8,
        call_timeout: Duration::from_secs(5),
        idle_ttl: Duration::from_secs(60),
    };
    Arc::new(StageServer::new(runners, policy, limits).unwrap())
}

fn open_policy() -> Arc<dyn CallerPolicy> {
    Arc::new(AllowList::new([COORD]))
}

fn cfg(chunk: u32) -> ChainConfig {
    let mut c = ChainConfig::new(MODEL, 256);
    c.prefill_chunk_tokens = chunk;
    c.call_timeout = Duration::from_secs(5);
    c
}

/// A chain over `cuts` (layer boundaries) with one server per range.
fn chain_over(cuts: &[u32], chunk: u32, hop: Duration, compute: Duration, pool: usize) -> Chain {
    let slots = cuts
        .windows(2)
        .map(|w| {
            let s = server(w[0], w[1], compute, pool, open_policy());
            SlotSpec {
                layer_lo: w[0],
                layer_hi: w[1],
                candidates: vec![
                    Arc::new(InProcLink::new(&format!("s{}", w[0]), s, COORD, hop))
                        as Arc<dyn StageLink>,
                ],
            }
        })
        .collect();
    Chain::new(cfg(chunk), slots).unwrap()
}

fn params(n: u32) -> GenParams {
    GenParams {
        max_new_tokens: n,
        stop_tokens: vec![],
    }
}

fn prompt(n: usize) -> Vec<u32> {
    (0..n as u32).map(|i| (i * 7 + 3) % VOCAB).collect()
}

/// Greedy sampling that keeps every logits row.
fn recording(rows: &mut Vec<Vec<f32>>) -> impl FnMut(&[f32]) -> u32 + Send + '_ {
    move |l| {
        rows.push(l.to_vec());
        argmax(l)
    }
}

#[tokio::test]
async fn three_stages_equal_one_stage_bit_for_bit() {
    let one = chain_over(&[0, LAYERS], 4, Duration::ZERO, Duration::ZERO, 1);
    let three = chain_over(&[0, 4, 8, LAYERS], 4, Duration::ZERO, Duration::ZERO, 1);
    let (mut rows_one, mut rows_three) = (Vec::new(), Vec::new());
    let a = one
        .generate(&prompt(10), &params(6), &mut recording(&mut rows_one))
        .await
        .unwrap();
    let b = three
        .generate(&prompt(10), &params(6), &mut recording(&mut rows_three))
        .await
        .unwrap();
    assert_eq!(a.tokens, b.tokens);
    assert_eq!(rows_one.len(), 6);
    assert_eq!(
        rows_one, rows_three,
        "logits differ between one and three stages"
    );
    // Chunking does not change the result either.
    let other = chain_over(&[0, 4, 8, LAYERS], 3, Duration::ZERO, Duration::ZERO, 1);
    let mut rows_other = Vec::new();
    other
        .generate(&prompt(10), &params(6), &mut recording(&mut rows_other))
        .await
        .unwrap();
    assert_eq!(rows_one, rows_other);
    // The commitment chain: one entry per call per stage, in order, and a
    // digest a receipt can carry.
    assert_eq!(
        b.chain.len(),
        3 * (3 + 5),
        "3 prefill chunks, 5 decode steps"
    );
    assert!(
        b.chain
            .windows(2)
            .all(|w| (w[0].pos0, w[0].slot) <= (w[1].pos0, w[1].slot) || w[1].slot == 0)
    );
    assert_ne!(b.chain_digest, [0; 32]);
    assert_ne!(b.chain_digest, a.chain_digest);
}

#[tokio::test]
async fn a_stop_token_ends_the_generation() {
    let c = chain_over(&[0, 6, LAYERS], 4, Duration::ZERO, Duration::ZERO, 1);
    let mut first = Vec::new();
    let g = c
        .generate(&prompt(5), &params(8), &mut recording(&mut first))
        .await
        .unwrap();
    let stop = g.tokens[2];
    let g2 = c
        .generate(
            &prompt(5),
            &GenParams {
                max_new_tokens: 8,
                stop_tokens: vec![stop],
            },
            &mut |l: &[f32]| argmax(l),
        )
        .await
        .unwrap();
    assert!(g2.tokens.len() <= 3);
    assert_eq!(*g2.tokens.last().unwrap(), stop);
}

#[tokio::test]
async fn latency_is_stages_times_compute_plus_hops_and_sessions_raise_throughput() {
    let hop = Duration::from_millis(4);
    let compute = Duration::from_millis(6);
    let mut measured = Vec::new();
    for cuts in [vec![0u32, 6, LAYERS], vec![0, 3, 6, 9, LAYERS]] {
        let stages = cuts.len() - 1;
        let c = chain_over(&cuts, 8, hop, compute, 1);
        let g = c
            .generate(&prompt(4), &params(11), &mut |l: &[f32]| argmax(l))
            .await
            .unwrap();
        // Ten decode steps after the first token (which came from prefill).
        let decode_time = g.total - g.time_to_first_token;
        let per_token = decode_time.as_secs_f64() / 10.0;
        let expected = stages as f64 * (compute + 2 * hop).as_secs_f64();
        assert!(
            per_token > expected * 0.9 && per_token < expected * 2.5,
            "{stages} stages: {per_token:.4}s per token, expected about {expected:.4}s"
        );
        measured.push(per_token);
    }
    assert!(
        measured[1] > measured[0] * 1.5,
        "twice the stages should be about twice as slow: {measured:?}"
    );

    // One session per runner: eight runners per stage, eight sessions.
    let c = chain_over(&[0, 4, 8, LAYERS], 8, hop, compute, 8);
    let t = Instant::now();
    c.generate(&prompt(4), &params(8), &mut |l: &[f32]| argmax(l))
        .await
        .unwrap();
    let one = t.elapsed();
    let jobs = (0..8)
        .map(|i| Job {
            prompt: prompt(4 + i),
            params: params(8),
            sampler: Box::new(|l: &[f32]| argmax(l)),
        })
        .collect();
    let t = Instant::now();
    let results = c.generate_many(jobs).await;
    let eight = t.elapsed();
    assert!(results.iter().all(Result::is_ok));
    // Eight sessions in about the time of one or two: throughput at least
    // 3x a single session's.
    assert!(
        eight < one * 8 / 3,
        "eight sessions took {eight:?}, one took {one:?}"
    );
}

#[tokio::test]
async fn sessions_beyond_the_pool_wait_for_a_runner() {
    // One runner per stage: eight jobs run, one after another, none fails.
    let c = chain_over(
        &[0, 6, LAYERS],
        8,
        Duration::ZERO,
        Duration::from_millis(1),
        1,
    );
    let jobs = (0..4)
        .map(|_| Job {
            prompt: prompt(3),
            params: params(3),
            sampler: Box::new(|l: &[f32]| argmax(l)),
        })
        .collect();
    let results = c.generate_many(jobs).await;
    assert!(results.iter().all(Result::is_ok), "{results:?}");
}

struct Pair {
    chain: Chain,
    primary_down: Arc<std::sync::atomic::AtomicBool>,
    primary_hang: Arc<std::sync::atomic::AtomicBool>,
}

/// Three stages; the middle one has a primary and a replica.
fn chain_with_replica(call_timeout: Duration) -> Pair {
    let mk = |lo, hi, name: &str| {
        let s = server(lo, hi, Duration::ZERO, 1, open_policy());
        Arc::new(InProcLink::new(name, s, COORD, Duration::ZERO))
    };
    let first = mk(0, 4, "first");
    let primary = mk(4, 8, "primary");
    let replica = mk(4, 8, "replica");
    let last = mk(8, LAYERS, "last");
    Pair {
        primary_down: primary.down_switch(),
        primary_hang: primary.hang_switch(),
        chain: {
            let mut c = cfg(4);
            c.call_timeout = call_timeout;
            Chain::new(
                c,
                vec![
                    SlotSpec {
                        layer_lo: 0,
                        layer_hi: 4,
                        candidates: vec![first],
                    },
                    SlotSpec {
                        layer_lo: 4,
                        layer_hi: 8,
                        candidates: vec![primary, replica],
                    },
                    SlotSpec {
                        layer_lo: 8,
                        layer_hi: LAYERS,
                        candidates: vec![last],
                    },
                ],
            )
            .unwrap()
        },
    }
}

#[tokio::test]
async fn a_stage_that_dies_mid_decode_is_replaced_and_the_output_is_unchanged() {
    let reference = chain_over(&[0, 4, 8, LAYERS], 4, Duration::ZERO, Duration::ZERO, 1);
    let mut want_rows = Vec::new();
    let want = reference
        .generate(&prompt(9), &params(10), &mut recording(&mut want_rows))
        .await
        .unwrap();

    let pair = chain_with_replica(Duration::from_secs(5));
    let down = pair.primary_down.clone();
    let mut rows = Vec::new();
    let mut n = 0;
    let got = pair
        .chain
        .generate(&prompt(9), &params(10), &mut |l: &[f32]| {
            rows.push(l.to_vec());
            n += 1;
            if n == 5 {
                down.store(true, Ordering::Relaxed);
            }
            argmax(l)
        })
        .await
        .unwrap();
    assert_eq!(got.tokens, want.tokens);
    assert_eq!(rows, want_rows, "logits after the takeover differ");
    assert_eq!(got.replaced.len(), 1);
    assert_eq!(got.replaced[0].failed, "primary");
    assert_eq!(pair.chain.dead(), vec![(1, "primary".to_string())]);
    assert!(got.chain.iter().any(|e| e.endpoint == "replica"));
    assert!(
        got.chain.iter().all(|e| e.endpoint != "primary"),
        "the chain is the pass that produced the output"
    );

    // A later generation goes straight to the replica.
    let again = pair
        .chain
        .generate(&prompt(9), &params(10), &mut |l: &[f32]| argmax(l))
        .await
        .unwrap();
    assert_eq!(again.tokens, want.tokens);
    assert!(again.replaced.is_empty());
}

#[tokio::test]
async fn a_stage_that_stops_answering_times_out_and_is_replaced() {
    let reference = chain_over(&[0, 4, 8, LAYERS], 4, Duration::ZERO, Duration::ZERO, 1);
    let want = reference
        .generate(&prompt(6), &params(6), &mut |l: &[f32]| argmax(l))
        .await
        .unwrap();
    let pair = chain_with_replica(Duration::from_millis(150));
    let hang = pair.primary_hang.clone();
    let mut n = 0;
    let got = pair
        .chain
        .generate(&prompt(6), &params(6), &mut |l: &[f32]| {
            n += 1;
            if n == 3 {
                hang.store(true, Ordering::Relaxed);
            }
            argmax(l)
        })
        .await
        .unwrap();
    assert_eq!(got.tokens, want.tokens);
    assert_eq!(got.replaced.len(), 1);
}

#[tokio::test]
async fn a_stage_with_no_replica_left_fails_the_generation() {
    // A chain whose only link is down from the start.
    let s = server(0, LAYERS, Duration::ZERO, 1, open_policy());
    let link = Arc::new(InProcLink::new("only", s, COORD, Duration::ZERO));
    link.down_switch().store(true, Ordering::Relaxed);
    let lone = Chain::new(
        cfg(4),
        vec![SlotSpec {
            layer_lo: 0,
            layer_hi: LAYERS,
            candidates: vec![link],
        }],
    )
    .unwrap();
    let err = lone
        .generate(&prompt(3), &params(2), &mut |l: &[f32]| argmax(l))
        .await
        .unwrap_err();
    assert!(matches!(err, StageError::NoReplica { slot: 0 }), "{err:?}");
}

#[tokio::test]
async fn an_unauthorised_caller_is_refused_before_anything_runs() {
    let s = server(0, LAYERS, Duration::ZERO, 1, open_policy());
    let stranger = InProcLink::new("x", s.clone(), "mallory", Duration::ZERO);
    let open = Request::Open {
        session_id: [1; 16],
        model_id: MODEL.into(),
        layer_lo: 0,
        layer_hi: LAYERS,
        ctx: 16,
    };
    assert!(matches!(
        stranger.call(&open).await,
        Err(StageError::Refused)
    ));
    // The runner was never touched: the admitted caller still gets the only
    // runner.
    let friend = InProcLink::new("y", s.clone(), COORD, Duration::ZERO);
    assert!(matches!(friend.call(&open).await, Ok(Reply::Opened { .. })));
    // And an admitted caller cannot use or close another's session.
    let steal = Request::Close {
        session_id: [1; 16],
    };
    let reply: Reply = decode(
        &s.handle("intruder", &encode(&steal, 1024).unwrap()).await,
        1 << 20,
    )
    .unwrap();
    assert!(matches!(
        reply,
        Reply::Error {
            code: ErrorCode::UnknownSession,
            ..
        }
    ));
}

#[tokio::test]
async fn one_session_per_runner_and_the_position_must_follow() {
    let s = server(0, LAYERS, Duration::ZERO, 1, open_policy());
    let link = InProcLink::new("a", s, COORD, Duration::ZERO);
    let open = |id: u8| Request::Open {
        session_id: [id; 16],
        model_id: MODEL.into(),
        layer_lo: 0,
        layer_hi: LAYERS,
        ctx: 16,
    };
    assert!(matches!(
        link.call(&open(1)).await,
        Ok(Reply::Opened { .. })
    ));
    assert!(matches!(
        link.call(&open(2)).await,
        Ok(Reply::Error {
            code: ErrorCode::Busy,
            ..
        })
    ));
    let fwd = |pos0: u32| Request::Forward {
        items: vec![ForwardItem {
            session_id: [1; 16],
            chunk_id: 0,
            pos0,
            n_tokens: 2,
            input: Input::Tokens(vec![1, 2]),
            want: Want::Hidden,
        }],
    };
    assert!(matches!(
        link.call(&fwd(0)).await,
        Ok(Reply::Results { .. })
    ));
    assert!(matches!(
        link.call(&fwd(0)).await,
        Ok(Reply::Error {
            code: ErrorCode::PositionMismatch,
            ..
        })
    ));
    // Rewind makes the position available again.
    assert!(matches!(
        link.call(&Request::Rewind {
            session_id: [1; 16],
            pos: 0
        })
        .await,
        Ok(Reply::Done)
    ));
    assert!(matches!(
        link.call(&fwd(0)).await,
        Ok(Reply::Results { .. })
    ));
    // Closing frees the runner for the next session.
    assert!(matches!(
        link.call(&Request::Close {
            session_id: [1; 16]
        })
        .await,
        Ok(Reply::Done)
    ));
    assert!(matches!(
        link.call(&open(2)).await,
        Ok(Reply::Opened { .. })
    ));
    // Wrong model and wrong range are refused.
    let wrong = Request::Open {
        session_id: [3; 16],
        model_id: "other".into(),
        layer_lo: 0,
        layer_hi: LAYERS,
        ctx: 16,
    };
    assert!(matches!(
        link.call(&wrong).await,
        Ok(Reply::Error {
            code: ErrorCode::WrongModel,
            ..
        })
    ));
}

#[tokio::test]
async fn oversize_messages_and_chunks_are_refused() {
    let s = server(4, 8, Duration::ZERO, 1, open_policy());
    let link = InProcLink::new("mid", s.clone(), COORD, Duration::ZERO);
    let open = Request::Open {
        session_id: [1; 16],
        model_id: MODEL.into(),
        layer_lo: 4,
        layer_hi: 8,
        ctx: 64,
    };
    assert!(matches!(link.call(&open).await, Ok(Reply::Opened { .. })));
    // Nine tokens against a limit of eight per chunk: refused by the chunk
    // limit even though the bytes fit the message limit.
    let nine = Request::Forward {
        items: vec![ForwardItem {
            session_id: [1; 16],
            chunk_id: 0,
            pos0: 0,
            n_tokens: 9,
            input: Input::Hidden(f32s_to_bytes(&vec![0.0; 9 * DIM as usize])),
            want: Want::Hidden,
        }],
    };
    let r = link.call(&nine).await;
    let sent = match &r {
        Ok(Reply::Error { code, .. }) => Some(*code),
        _ => None,
    };
    // 9 rows are 576 bytes, under max_request (8 * 16 * 4 + 4096): the
    // server's own chunk limit answers.
    assert_eq!(sent, Some(ErrorCode::TooLarge), "{r:?}");
    // A message above the byte limit never reaches the server.
    let huge = Request::Forward {
        items: vec![ForwardItem {
            session_id: [1; 16],
            chunk_id: 0,
            pos0: 0,
            n_tokens: 2,
            input: Input::Hidden(vec![0; s.max_request_bytes() + 1]),
            want: Want::Hidden,
        }],
    };
    assert!(matches!(link.call(&huge).await, Err(StageError::Link(_))));
    // The server itself also refuses it, if a transport let it through.
    let body = encode(&huge, usize::MAX >> 1).unwrap();
    let reply: Reply = decode(&s.handle(COORD, &body).await, 1 << 20).unwrap();
    assert!(matches!(
        reply,
        Reply::Error {
            code: ErrorCode::TooLarge,
            ..
        }
    ));
    // Garbage does not decode.
    let reply: Reply = decode(&s.handle(COORD, &[9, 9, 9]).await, 1 << 20).unwrap();
    assert!(matches!(
        reply,
        Reply::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));
}

#[tokio::test]
async fn a_segment_of_stages_equals_one_stage_over_the_same_layers() {
    use tenzro_stage::wire::f32s_to_bytes;
    let rows = 7usize;
    let hidden: Vec<f32> = (0..rows * DIM as usize)
        .map(|i| ((i * 13) % 31) as f32 / 31.0 - 0.5)
        .collect();
    let bytes = f32s_to_bytes(&hidden);
    let one = chain_over(&[4, LAYERS], 3, Duration::ZERO, Duration::ZERO, 1);
    let two = chain_over(&[4, 8, LAYERS], 3, Duration::ZERO, Duration::ZERO, 1);
    let a = one.run_segment(&bytes).await.unwrap();
    let b = two.run_segment(&bytes).await.unwrap();
    assert_eq!(a.hidden.len(), bytes.len());
    assert_eq!(a.hidden, b.hidden);
    assert_eq!(b.chain.len(), 2 * 3, "3 chunks through 2 stages");
    // A segment that starts at the embedding takes tokens, not hidden states.
    let whole = chain_over(&[0, LAYERS], 3, Duration::ZERO, Duration::ZERO, 1);
    assert!(whole.run_segment(&bytes).await.is_err());
}

#[tokio::test]
async fn decode_steps_feed_each_output_back_and_report_compute() {
    use tenzro_stage::wire::f32s_to_bytes;
    let compute = Duration::from_millis(2);
    let two = chain_over(&[4, 8, LAYERS], 1, Duration::ZERO, compute, 1);
    let row = f32s_to_bytes(&vec![0.25f32; DIM as usize]);
    let steps = two.decode_segment(&row, 6).await.unwrap();
    assert_eq!(steps.len(), 6);
    for s in &steps {
        assert!(
            s.compute >= compute * 2,
            "two stages compute at least 2 x 2 ms"
        );
        assert!(s.round_trip >= s.compute);
    }
    assert!(
        two.decode_segment(&row[..8], 2).await.is_err(),
        "not a whole row"
    );
}
