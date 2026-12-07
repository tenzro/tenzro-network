//! The chain over real iroh QUIC connections on the loopback interface.

use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::presets;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr};
use tenzro_iroh::identity_transport::on_loopback;
use tenzro_iroh::limits::AdmissionLimits;
use tenzro_stage::testing::{FakeRunner, argmax};
use tenzro_stage::wire::{ALPN_STAGE, ForwardItem, Input, Reply, Request, Want};
use tenzro_stage::{
    AllowList, Chain, ChainConfig, GenParams, IrohLink, SlotSpec, StageError, StageLimits,
    StageLink, StageServer,
};

const MODEL: &str = "fake/model";
const LAYERS: u32 = 8;
const DIM: u32 = 16;
const VOCAB: u32 = 40;

async fn bind() -> Endpoint {
    on_loopback(Endpoint::builder(presets::Minimal))
        .bind()
        .await
        .unwrap()
}

fn admission() -> AdmissionLimits {
    AdmissionLimits {
        max_in_flight: 64,
        max_in_flight_per_peer: 16,
        read_timeout: Duration::from_secs(5),
        write_timeout: Duration::from_secs(5),
    }
}

async fn stage(lo: u32, hi: u32, allowed: &Endpoint) -> (Router, EndpointAddr, Arc<StageServer>) {
    let runner = FakeRunner::new(MODEL, LAYERS, lo, hi, DIM, VOCAB).boxed();
    let policy = Arc::new(AllowList::new([allowed.id().to_string()]));
    let limits = StageLimits {
        max_chunk_tokens: 8,
        call_timeout: Duration::from_secs(5),
        idle_ttl: Duration::from_secs(60),
    };
    let server = Arc::new(StageServer::new(vec![runner], policy, limits).unwrap());
    let endpoint = bind().await;
    let router = Router::builder(endpoint)
        .accept(ALPN_STAGE, server.protocol(admission()))
        .spawn();
    let addr = router.endpoint().addr();
    (router, addr, server)
}

#[tokio::test]
async fn a_chain_over_quic_gives_the_same_tokens_and_refuses_strangers_and_oversize() {
    let client = bind().await;
    let (_r1, a1, _) = stage(0, 4, &client).await;
    let (_r2, a2, s2) = stage(4, LAYERS, &client).await;
    let timeout = Duration::from_secs(5);
    let link = |addr: &EndpointAddr| -> Arc<dyn StageLink> {
        Arc::new(IrohLink::new(client.clone(), addr.clone(), timeout).with_limits(1 << 20, 1 << 20))
    };
    let mut cfg = ChainConfig::new(MODEL, 128);
    cfg.prefill_chunk_tokens = 4;
    let chain = Chain::new(
        cfg.clone(),
        vec![
            SlotSpec {
                layer_lo: 0,
                layer_hi: 4,
                candidates: vec![link(&a1)],
            },
            SlotSpec {
                layer_lo: 4,
                layer_hi: LAYERS,
                candidates: vec![link(&a2)],
            },
        ],
    )
    .unwrap();
    let prompt: Vec<u32> = (0..9).map(|i| (i * 5 + 1) % VOCAB).collect();
    let params = GenParams {
        max_new_tokens: 6,
        stop_tokens: vec![],
    };
    let got = chain
        .generate(&prompt, &params, &mut |l: &[f32]| argmax(l))
        .await
        .unwrap();

    // The same model in one runner, in this process.
    let mut whole = FakeRunner::new(MODEL, LAYERS, 0, LAYERS, DIM, VOCAB);
    use tenzro_stage::StageRunner;
    let mut fed = prompt.clone();
    let mut want = Vec::new();
    let mut pos = 0u32;
    let mut feed = fed.clone();
    for _ in 0..6 {
        let h = whole.embed(&feed).unwrap();
        let out = whole.forward(pos, &h).unwrap();
        pos += feed.len() as u32;
        let row = &out[out.len() - DIM as usize..];
        let t = argmax(&whole.logits(row).unwrap());
        want.push(t);
        fed.push(t);
        feed = vec![t];
    }
    assert_eq!(got.tokens, want);
    assert_eq!(got.chain.len(), 2 * (3 + 5));

    // A caller the stage does not admit is refused, and so is a message
    // above the stage's limit.
    let stranger = bind().await;
    let outsider = IrohLink::new(stranger, a2.clone(), timeout);
    let open = Request::Open {
        session_id: [9; 16],
        model_id: MODEL.into(),
        layer_lo: 4,
        layer_hi: LAYERS,
        ctx: 16,
    };
    assert!(matches!(
        outsider.call(&open).await,
        Err(StageError::Refused)
    ));

    let insider = IrohLink::new(client.clone(), a2.clone(), timeout);
    assert!(matches!(
        insider.call(&open).await,
        Ok(Reply::Opened { .. })
    ));
    let huge = Request::Forward {
        items: vec![ForwardItem {
            session_id: [9; 16],
            chunk_id: 0,
            pos0: 0,
            n_tokens: 2,
            input: Input::Hidden(vec![0; s2.max_request_bytes() + 1]),
            want: Want::Hidden,
        }],
    };
    assert!(insider.call(&huge).await.is_err());
}
