//! A ds4-layout model served through the node's own model runtime, with a
//! scripted core standing in for ds4: the same claims, generation entry
//! points, token accounting, busy refusal, cancellation and failed-open
//! handling as the native engine goes through.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Barrier};

use praecise_runtime::ds4::{Ds4Core, Ds4Engine, Ds4Error, Prefill};
use tenzro_model::model_host::Engine;
use tenzro_model::traffic::TrafficManager;
use tenzro_model::{ChatMessage, GenerationConfig, ModelError, ModelHost, ModelRuntime};

const MODEL: &str = "ergo-fake";
const GIB: u64 = 1 << 30;

struct Fake {
    reply: Vec<&'static str>,
    at: usize,
    pos: usize,
    gate: Option<Arc<Barrier>>,
}

impl Ds4Core for Fake {
    fn encode_chat(&mut self, system: Option<&str>, prompt: &str) -> Result<Vec<i32>, Ds4Error> {
        Ok(vec![1; system.map_or(0, str::len) + prompt.len()])
    }
    fn prefill(&mut self, tokens: &[i32], _: &AtomicBool) -> Result<Prefill, Ds4Error> {
        if let Some(g) = self.gate.take() {
            g.wait();
            g.wait();
        }
        self.pos = tokens.len();
        self.at = 0;
        Ok(Prefill::Done)
    }
    fn sample(&mut self, _: f32, _: f32, _: f32, _: &mut u64) -> i32 {
        i32::try_from(self.at).unwrap()
    }
    fn eval(&mut self, _: i32) -> Result<(), Ds4Error> {
        self.at += 1;
        self.pos += 1;
        Ok(())
    }
    fn is_stop(&self, t: i32) -> bool {
        usize::try_from(t).unwrap() >= self.reply.len()
    }
    fn token_bytes(&self, t: i32) -> Vec<u8> {
        self.reply[usize::try_from(t).unwrap()].as_bytes().to_vec()
    }
    fn position(&self) -> usize {
        self.pos
    }
    fn capacity(&self) -> usize {
        4096
    }
}

fn opener(
    gate: Option<Arc<Barrier>>,
) -> impl FnOnce(
    praecise_runtime::ds4::MemoryPlan,
) -> Result<Arc<dyn tenzro_model::ds4_serve::Ds4Session>, Ds4Error>
       + Send
       + 'static {
    move |plan| {
        assert!(plan.cache_bytes >= praecise_runtime::ds4::plan::MIN_CACHE_BYTES);
        Ok(Arc::new(Ds4Engine::new(Fake {
            reply: vec!["Lis", "bon"],
            at: 0,
            pos: 0,
            gate,
        })) as Arc<dyn tenzro_model::ds4_serve::Ds4Session>)
    }
}

fn config() -> GenerationConfig {
    GenerationConfig {
        max_tokens: 16,
        ..GenerationConfig::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ds4_model_is_served_through_the_runtime() {
    tenzro_model::access::as_node(run()).await;
}

async fn run() {
    // A ledger that can hold the plan whatever machine this runs on.
    let _ = tenzro_model::memory_budget::install_global(
        tenzro_model::memory_budget::BudgetConfig::with_total(1024 * GIB),
    );
    let host = Arc::new(ModelHost::new(TrafficManager::default()));
    let runtime = Arc::new(
        ModelRuntime::with_host(Arc::clone(&host), tenzro_model::CatalogCell::default())
            .expect("runtime"),
    );
    let gate = Arc::new(Barrier::new(2));
    match runtime
        .load_ds4_with(MODEL, 48 * GIB, opener(Some(Arc::clone(&gate))))
        .await
    {
        Ok(()) => {}
        // The machine's measured free memory vetoes the plan: nothing to test.
        Err(ModelError::InsufficientMemory { .. }) => {
            println!("ds4_runtime: skipped, this machine has too little free memory");
            return;
        }
        Err(e) => panic!("{e}"),
    }
    assert!(runtime.is_loaded(MODEL));
    // one engine per model
    assert!(matches!(
        host.claim(MODEL, Engine::Praecise).err().unwrap(),
        ModelError::EngineConflict { held_by, .. } if held_by == "ds4"
    ));

    // a second request while the first runs is refused as busy
    let first = {
        let runtime = Arc::clone(&runtime);
        tokio::spawn(tenzro_model::access::as_node(async move {
            runtime.generate(MODEL, "Capital?", &config()).await
        }))
    };
    let g = Arc::clone(&gate);
    tokio::task::spawn_blocking(move || g.wait()).await.unwrap();
    let second = runtime.generate(MODEL, "again", &config()).await;
    assert!(matches!(second, Err(ModelError::Busy(_))), "{second:?}");
    let g = Arc::clone(&gate);
    tokio::task::spawn_blocking(move || g.wait()).await.unwrap();
    let r = first.await.unwrap().unwrap();
    assert_eq!(r.text, "Lisbon");
    assert_eq!(r.input_tokens, 8);
    assert_eq!(r.output_tokens, 2);

    // chat, with the system prompt kept apart from the user turn
    let messages = [
        ChatMessage {
            role: "system".into(),
            content: "Be brief.".into(),
            ..ChatMessage::default()
        },
        ChatMessage {
            role: "user".into(),
            content: "Hi".into(),
            ..ChatMessage::default()
        },
    ];
    let r = runtime
        .generate_chat(MODEL, &messages, &config())
        .await
        .unwrap();
    assert_eq!(r.input_tokens, 11);
    assert_eq!(r.output_tokens, 2);

    // streaming: token chunks, and the same counts
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let r = runtime
        .generate_stream(MODEL, "Capital?", &config(), tx)
        .await
        .unwrap();
    let mut chunks = Vec::new();
    while let Some(c) = rx.recv().await {
        chunks.push(c);
    }
    assert_eq!(chunks, ["Lis", "bon"]);
    assert_eq!(r.output_tokens, 2);

    // a spot request's flag cancels
    let flag = Arc::new(AtomicBool::new(true));
    let r = runtime
        .generate_chat_yielding(MODEL, &messages, &config(), flag)
        .await
        .unwrap();
    assert_eq!(r.output_tokens, 0);

    // tools are refused
    let tools = [tenzro_model::chat::ToolDefinition {
        name: "t".into(),
        description: None,
        input_schema: serde_json::json!({"type": "object"}),
    }];
    assert!(runtime
        .generate_chat_with_tools(MODEL, &messages, &tools, &config())
        .await
        .is_err());

    runtime.unload_model(MODEL).await.unwrap();
    assert!(!runtime.is_loaded(MODEL));
    host.claim(MODEL, Engine::Praecise).unwrap().commit();
    host.release(MODEL, Engine::Praecise);

    // a failed open names the restart and refuses every later open
    assert!(!runtime.ds4_restart_required());
    let e = runtime
        .load_ds4_with("ergo-bad", 48 * GIB, |_| {
            Err::<Arc<dyn tenzro_model::ds4_serve::Ds4Session>, _>(Ds4Error::Engine(
                "no such file".into(),
            ))
        })
        .await
        .unwrap_err();
    assert!(e.to_string().contains("restarted"), "{e}");
    assert!(runtime.ds4_restart_required());
    assert!(!runtime.is_loaded("ergo-bad"));
    // the failed open gave its memory and claim back
    host.claim("ergo-bad", Engine::Praecise).unwrap().commit();
    let e = runtime
        .load_ds4_with(MODEL, 48 * GIB, opener(None))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("restarted"), "{e}");
}
