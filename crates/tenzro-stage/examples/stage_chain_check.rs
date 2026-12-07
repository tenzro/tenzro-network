//! Two modes of one executable, for checking a chain of ds4 stages over iroh.
//!
//! ```text
//! stage_chain_check serve --model SLICE.gguf --layers A:B --endpoint-file F
//!     [--model-id ID] [--vram-gib N] [--cache-gib N] [--ctx N] [--cpu]
//! stage_chain_check drive --stage F1=A:B --stage F2=C:D ... --hidden-in IN.f32
//!     --chunk-rows N --out OUT.f32 [--model-id ID] [--ctx N]
//! ```
//!
//! `serve` opens the layers A..=B (inclusive, like the slice tool) of a ds4
//! model file as a stage and serves it on a loopback iroh endpoint, whose
//! address it writes to F once it is listening. It admits ANY caller: it is a
//! check tool bound to the loopback interface, not a node.
//!
//! `drive` is the coordinator: it sends the hidden states in IN (raw f32
//! rows of the model's width) through the listed stages in order, in chunks
//! of N rows, writes the hidden states leaving the last stage to OUT, and
//! prints the commitment chain digest and the per-hop timings.
//!
//! ```text
//! stage_chain_check bench --stage F=A:B ... --hidden-in DUMP.f32
//!     [--steps 64] [--warmup 8] [--label NAME] [--model-id ID] [--ctx N]
//! ```
//!
//! `bench` takes the LAST row of the dump, sends it through the stages as a
//! single-row call (a decode step), feeds each output back as the next
//! input, and reports per step the round trip, the stage compute time and
//! the transport overhead, then median/p10/p90 compute per step and per
//! layer and the effective weight bandwidth. The values are not a real
//! continuation: only the timing means anything.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::presets;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr};
use praecise_runtime::ds4::MemoryPlan;
use praecise_runtime::ds4::native::OpenOptions;
use praecise_runtime::ds4::plan::GIB;
use tenzro_iroh::identity_transport::on_loopback;
use tenzro_iroh::limits::AdmissionLimits;
use tenzro_stage::bench::BenchReport;
use tenzro_stage::ds4::Ds4StageRunner;
use tenzro_stage::{
    ALPN_STAGE, CallerPolicy, Chain, ChainConfig, IrohLink, SlotSpec, StageLimits, StageLink,
    StageServer,
};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// Admits every caller. Only for this tool, which listens on loopback.
struct AnyCaller;

impl CallerPolicy for AnyCaller {
    fn admits(&self, _caller: &str) -> bool {
        true
    }
}

fn parse_layers(s: &str) -> Res<(u32, u32)> {
    let (a, b) = s.split_once(':').ok_or("layers are A:B")?;
    Ok((a.parse()?, b.parse()?))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[tokio::main]
async fn main() -> Res<()> {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_default();
    let rest: Vec<String> = args.collect();
    match mode.as_str() {
        "serve" => serve(rest).await,
        "drive" => drive(rest).await,
        "bench" => bench(rest).await,
        _ => Err("usage: stage_chain_check serve|drive ... (see the file header)".into()),
    }
}

async fn serve(args: Vec<String>) -> Res<()> {
    let (mut model, mut layers, mut file) = (None, None, None);
    let (mut model_id, mut vram, mut cache, mut ctx, mut cpu) =
        ("ergo".to_string(), 40u64, 8u64, 512u32, false);
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let mut value = |n: &str| it.next().ok_or(format!("{n} needs a value"));
        match a.as_str() {
            "--model" => model = Some(PathBuf::from(value("--model")?)),
            "--layers" => layers = Some(parse_layers(&value("--layers")?)?),
            "--endpoint-file" => file = Some(PathBuf::from(value("--endpoint-file")?)),
            "--model-id" => model_id = value("--model-id")?,
            "--vram-gib" => vram = value("--vram-gib")?.parse()?,
            "--cache-gib" => cache = value("--cache-gib")?.parse()?,
            "--ctx" => ctx = value("--ctx")?.parse()?,
            "--cpu" => cpu = true,
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    let (model, (lo, hi), file) = (
        model.ok_or("--model is required")?,
        layers.ok_or("--layers is required")?,
        file.ok_or("--endpoint-file is required")?,
    );
    let mut options = OpenOptions::new(MemoryPlan {
        gpu_vram_bytes: vram * GIB,
        cache_bytes: cache * GIB,
    });
    options.context_size = ctx;
    options.cuda = !cpu && cfg!(feature = "ds4-cuda");
    let started = std::time::Instant::now();
    let runner = Ds4StageRunner::open(&model, lo, hi, &options, &model_id)?;
    eprintln!(
        "opened layers {lo}..={hi} in {:.1} s (max {} rows per call)",
        started.elapsed().as_secs_f64(),
        runner.max_tokens()
    );
    let limits = StageLimits {
        max_chunk_tokens: runner.max_tokens().min(512),
        call_timeout: Duration::from_secs(900),
        idle_ttl: Duration::from_secs(3600),
    };
    // One ds4 stage per process: a pool of one.
    let server = Arc::new(StageServer::new(
        vec![Box::new(runner)],
        Arc::new(AnyCaller),
        limits,
    )?);
    let endpoint = on_loopback(Endpoint::builder(presets::Minimal))
        .bind()
        .await?;
    let admission = AdmissionLimits {
        max_in_flight: 16,
        max_in_flight_per_peer: 16,
        read_timeout: Duration::from_secs(900),
        write_timeout: Duration::from_secs(900),
    };
    let router = Router::builder(endpoint)
        .accept(ALPN_STAGE, server.protocol(admission))
        .spawn();
    let tmp = file.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec(&router.endpoint().addr())?)?;
    std::fs::rename(&tmp, &file)?;
    eprintln!("serving layers {lo}..={hi}; endpoint in {}", file.display());
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    router.shutdown().await?;
    Ok(())
}

async fn drive(args: Vec<String>) -> Res<()> {
    let mut stages: Vec<(PathBuf, (u32, u32))> = Vec::new();
    let (mut input, mut out, mut rows) = (None, None, 0usize);
    let (mut model_id, mut ctx) = ("ergo".to_string(), 512u32);
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let mut value = |n: &str| it.next().ok_or(format!("{n} needs a value"));
        match a.as_str() {
            "--stage" => {
                let v = value("--stage")?;
                let (f, l) = v.rsplit_once('=').ok_or("--stage is FILE=A:B")?;
                stages.push((PathBuf::from(f), parse_layers(l)?));
            }
            "--hidden-in" => input = Some(PathBuf::from(value("--hidden-in")?)),
            "--out" => out = Some(PathBuf::from(value("--out")?)),
            "--chunk-rows" => rows = value("--chunk-rows")?.parse()?,
            "--model-id" => model_id = value("--model-id")?,
            "--ctx" => ctx = value("--ctx")?.parse()?,
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    let (input, out) = (
        input.ok_or("--hidden-in is required")?,
        out.ok_or("--out is required")?,
    );
    if stages.is_empty() || rows == 0 {
        return Err("give at least one --stage and a --chunk-rows".into());
    }
    let hidden = std::fs::read(&input)?;
    let client = on_loopback(Endpoint::builder(presets::Minimal))
        .bind()
        .await?;
    let io = Duration::from_secs(900);
    let mut slots = Vec::new();
    for (file, (lo, hi)) in &stages {
        let addr: EndpointAddr = serde_json::from_slice(&std::fs::read(file)?)?;
        let link: Arc<dyn StageLink> =
            Arc::new(IrohLink::new(client.clone(), addr, io).with_limits(64 << 20, 64 << 20));
        slots.push(SlotSpec {
            layer_lo: *lo,
            layer_hi: hi + 1,
            candidates: vec![link],
        });
    }
    let mut cfg = ChainConfig::new(model_id, ctx);
    cfg.prefill_chunk_tokens = rows as u32;
    cfg.call_timeout = io;
    let chain = Chain::new(cfg, slots)?;
    let run = chain.run_segment(&hidden).await?;
    std::fs::write(&out, &run.hidden)?;
    println!("chain_digest {}", hex(&run.chain_digest));
    for (e, h) in run.chain.iter().zip(&run.hops) {
        println!(
            "hop stage {} pos0 {} rows {} rtt_ms {:.1} compute_ms {:.1} commitment {}",
            h.slot,
            e.pos0,
            h.n_tokens,
            h.round_trip.as_secs_f64() * 1e3,
            h.compute.as_secs_f64() * 1e3,
            hex(&e.commitment[..8]),
        );
    }
    println!(
        "total_ms {:.1} out_bytes {}",
        run.total.as_secs_f64() * 1e3,
        run.hidden.len()
    );
    Ok(())
}

async fn bench(args: Vec<String>) -> Res<()> {
    let mut stages: Vec<(PathBuf, (u32, u32))> = Vec::new();
    let mut input = None;
    let (mut steps, mut warmup, mut label) = (64usize, 8usize, "bench".to_string());
    let (mut model_id, mut ctx) = ("ergo".to_string(), 512u32);
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let mut value = |n: &str| it.next().ok_or(format!("{n} needs a value"));
        match a.as_str() {
            "--stage" => {
                let v = value("--stage")?;
                let (f, l) = v.rsplit_once('=').ok_or("--stage is FILE=A:B")?;
                stages.push((PathBuf::from(f), parse_layers(l)?));
            }
            "--hidden-in" => input = Some(PathBuf::from(value("--hidden-in")?)),
            "--steps" => steps = value("--steps")?.parse()?,
            "--warmup" => warmup = value("--warmup")?.parse()?,
            "--label" => label = value("--label")?,
            "--model-id" => model_id = value("--model-id")?,
            "--ctx" => ctx = value("--ctx")?.parse()?,
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    let input = input.ok_or("--hidden-in is required")?;
    if stages.is_empty() || steps == 0 {
        return Err("give at least one --stage and --steps".into());
    }
    let dump = std::fs::read(&input)?;
    let row_bytes = 8192 * 4;
    if dump.len() < row_bytes || dump.len() % row_bytes != 0 {
        return Err("the dump is not whole rows of 8192 f32".into());
    }
    let row = &dump[dump.len() - row_bytes..];
    let client = on_loopback(Endpoint::builder(presets::Minimal))
        .bind()
        .await?;
    let io = Duration::from_secs(900);
    let mut slots = Vec::new();
    let mut layers = 0;
    for (file, (lo, hi)) in &stages {
        let addr: EndpointAddr = serde_json::from_slice(&std::fs::read(file)?)?;
        let link: Arc<dyn StageLink> =
            Arc::new(IrohLink::new(client.clone(), addr, io).with_limits(64 << 20, 64 << 20));
        slots.push(SlotSpec {
            layer_lo: *lo,
            layer_hi: hi + 1,
            candidates: vec![link],
        });
        layers += hi - lo + 1;
    }
    let mut cfg = ChainConfig::new(model_id, ctx);
    cfg.prefill_chunk_tokens = 1;
    cfg.call_timeout = io;
    let chain = Chain::new(cfg, slots)?;
    let all = chain.decode_segment(row, warmup + steps).await?;
    print!("{}", BenchReport::new(&label, layers, warmup, all).render());
    Ok(())
}
