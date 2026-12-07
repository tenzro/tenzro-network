//! The November 2026 catalog additions: what each new entry pins, the
//! licence it carries, and the models that stay out of the catalog until the
//! engine can load them.

use std::sync::LazyLock;

use tenzro_catalog::*;

fn seeded() -> &'static Catalog {
    static SEED: LazyLock<Catalog> = LazyLock::new(|| {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seed");
        let entries = read_entries(&dir).expect("the seed parses");
        let (catalog, errors) = Catalog::build(entries);
        assert!(errors.is_empty(), "seed entries refused: {errors:?}");
        catalog
    });
    &SEED
}

fn entry(id: &str) -> CatalogEntry {
    seeded()
        .entry(id)
        .cloned()
        .unwrap_or_else(|| panic!("{id} is not in the catalog"))
}

/// Every new entry names the repository and precision it was chosen at, is
/// permissively licensed, and pins every file it downloads at one commit.
#[test]
fn the_new_entries_pin_their_files_at_the_chosen_precision() {
    // Nanbeige 4.3 33B stays by the owner's decision of 28 Nov 2026: its Q8_0
    // is a community quant (bartowski) with no model-specific measurement
    // against BF16 (66 GB, over the 60 GB budget), the highest precision that
    // fits. The Inkling 2 entries have the vendor-side evidence in their
    // descriptions.
    for (id, repo, engine, quant) in [
        (
            "nanbeige4.3-33b",
            "bartowski/Nanbeige_Nanbeige4.3-33B-GGUF",
            "gguf",
            Some("Q8_0"),
        ),
        (
            "k2-horizon-mova-36b-a4b",
            "IFM/K2-Horizon-MoVA-36B-A4B-GGUF",
            "gguf",
            Some("Q8_0"),
        ),
        (
            "mimo-v2.6-distill-qwen-9b",
            "bartowski/MiMo-V2.6-Distill-Qwen-9B-GGUF",
            "gguf",
            Some("BF16"),
        ),
        (
            "paddleocr-vl-1.6",
            "PaddlePaddle/PaddleOCR-VL-1.6-GGUF",
            "gguf",
            Some("BF16"),
        ),
        (
            "harrier-oss-v1-0.6b",
            "onnx-community/harrier-oss-v1-0.6b-ONNX",
            "onnx-text-embedding",
            None,
        ),
        (
            "qwen3-vl-embedding-8b",
            "gorse-io/Qwen3-VL-Embedding-8B-GGUF",
            "embed",
            Some("BF16"),
        ),
        (
            "inkling-2-mini",
            "ggml-org/Inkling-2-Mini-GGUF",
            "gguf",
            Some("Q8_0"),
        ),
        (
            "inkling-2-small",
            "unsloth/Inkling-2-Small-GGUF",
            "gguf",
            Some("Q8_0"),
        ),
        (
            "inkling-2-mini-q4",
            "ggml-org/Inkling-2-Mini-GGUF",
            "gguf",
            Some("IQ4_NL"),
        ),
        (
            "qwen4-35b-a3b",
            "unsloth/Qwen4-35B-A3B-GGUF",
            "gguf",
            Some("UD-Q4_K_M"),
        ),
        (
            "t0-gamma",
            "theforecastingcompany/t0-gamma-onnx-fp16",
            "onnx-forecast",
            None,
        ),
    ] {
        let e = entry(id);
        assert_eq!(e.model.engine(), engine, "{id}");
        assert_eq!(e.licence.effective_tier(), LicenseTier::Permissive, "{id}");
        assert!(!e.components.is_empty(), "{id}");
        let revisions: std::collections::HashSet<_> =
            e.components.iter().map(|c| c.revision()).collect();
        assert_eq!(revisions.len(), 1, "{id}: one commit");
        assert!(e.components.iter().all(|c| c.repo == repo), "{id}: {repo}");
        let total: u64 = e.components.iter().map(|c| c.size).sum();
        match &e.model {
            ModelSpec::Gguf(m) => {
                assert_eq!(Some(m.quantization.as_str()), quant, "{id}");
                assert_eq!(m.size_bytes, total, "{id}: size is the sum of its files");
                assert!(m.min_ram_gb as u64 * (1 << 30) > total, "{id}: RAM floor");
            }
            ModelSpec::Embed(m) => {
                assert_eq!(Some(m.quantization.as_str()), quant, "{id}");
                assert_eq!(m.size_bytes, total, "{id}");
            }
            ModelSpec::OnnxTextEmbedding(m) => assert_eq!(m.size_bytes, total, "{id}"),
            ModelSpec::OnnxForecast(m) => assert_eq!(m.size_bytes, total, "{id}"),
            _ => panic!("{id}: unexpected engine"),
        }
        e.validate().unwrap_or_else(|err| panic!("{err}"));
    }
}

/// The two architectures added for these entries resolve to the GGUF
/// architecture strings the pinned engine's llama.cpp registers.
#[test]
fn the_new_architecture_labels_name_the_engine_architectures() {
    assert_eq!(
        ModelArchitecture::K2Horizon.engine_architectures().unwrap(),
        &["k2-horizon"]
    );
    assert_eq!(
        ModelArchitecture::PaddleOcr.engine_architectures().unwrap(),
        &["paddleocr"]
    );
    assert_eq!(
        ModelArchitecture::Inkling2.engine_architectures().unwrap(),
        &["inkling2"]
    );
    assert_eq!(
        ModelArchitecture::Inkling2Loop
            .engine_architectures()
            .unwrap(),
        &["inkling2_loop"]
    );
    for (id, arch) in [
        ("k2-horizon-mova-36b-a4b", ModelArchitecture::K2Horizon),
        ("paddleocr-vl-1.6", ModelArchitecture::PaddleOcr),
        ("inkling-2-mini", ModelArchitecture::Inkling2Loop),
        ("inkling-2-small", ModelArchitecture::Inkling2),
        ("inkling-2-mini-q4", ModelArchitecture::Inkling2Loop),
        ("qwen4-35b-a3b", ModelArchitecture::Qwen4Exp),
        ("nanbeige4.3-33b", ModelArchitecture::Llama),
        ("mimo-v2.6-distill-qwen-9b", ModelArchitecture::Qwen35),
    ] {
        let ModelSpec::Gguf(m) = entry(id).model else {
            panic!("{id}")
        };
        assert_eq!(m.architecture, arch, "{id}");
        assert!(
            matches!(entry(id).model.loader(), Loader::Engine(_)),
            "{id}"
        );
    }
}

/// A mixture of experts reports its active parameters, and the vision
/// entries name their projector among their files.
#[test]
fn the_new_language_entries_describe_their_shape() {
    let ModelSpec::Gguf(k2) = entry("k2-horizon-mova-36b-a4b").model else {
        panic!()
    };
    assert_eq!(parse_params_active_b(&k2.parameters), 4.0);
    assert_eq!(k2.moe.as_ref().map(|m| m.num_experts), Some(100));
    for (id, active_b, experts) in [("inkling-2-mini", 3.4, 128), ("inkling-2-small", 17.0, 384)] {
        let ModelSpec::Gguf(m) = entry(id).model else {
            panic!("{id}")
        };
        assert_eq!(parse_params_active_b(&m.parameters), active_b, "{id}");
        let moe = m.moe.as_ref().unwrap_or_else(|| panic!("{id}: no moe"));
        assert_eq!(
            (moe.num_experts, moe.experts_per_token),
            (experts, 8),
            "{id}"
        );
    }
    for id in [
        "inkling-2-mini",
        "inkling-2-mini-q4",
        "qwen4-35b-a3b",
        "inkling-2-small",
        "mimo-v2.6-distill-qwen-9b",
        "paddleocr-vl-1.6",
        "qwen3-vl-embedding-8b",
    ] {
        let e = entry(id);
        let projector = match &e.model {
            ModelSpec::Gguf(m) => m.mmproj.clone(),
            ModelSpec::Embed(m) => m.mmproj.clone(),
            _ => None,
        }
        .unwrap_or_else(|| panic!("{id}: no projector"));
        assert!(
            e.component(&e.components[0].repo, &projector.filename)
                .is_some(),
            "{id}: projector not pinned"
        );
    }
}

/// Qwen-Image-2.1 is under a research-only licence: non-commercial tier,
/// never listed for paid serving, and its conditions say it is served gated
/// or private only.
#[test]
fn a_research_only_licence_keeps_its_model_off_the_public_path() {
    let e = entry("qwen-image-2.1");
    assert_eq!(e.licence.effective_tier(), LicenseTier::NonCommercial);
    assert!(!seeded().permits_paid_use("qwen-image-2.1"));
    assert_eq!(e.licence.id.as_deref(), Some("qwen-research"));
    let conditions = e.licence.conditions.as_deref().unwrap();
    assert!(conditions.contains("--gated or --private"), "{conditions}");
    assert!(conditions.contains("never --public"), "{conditions}");
}

/// Models whose architecture or pipeline the pinned engine does not load,
/// or whose weights cannot be held here, have no entry: an entry would be
/// listed and then fail at load.
#[test]
fn models_the_engine_cannot_load_have_no_entry() {
    for id in [
        "hy4",
        "hy4-flash",
        "kimi-k3.1-pro",
        "nemotron-3.5-rerank-8b",
        "nemotron-3.5-rerank-1b",
        "timestral-209m",
        "timesfm-3.0",
        "ming-3.0-tts",
        "phonon-31m-en",
        "fish-audio-drama-3",
        "trellis-2",
        "qwen-image-2.1-turbo",
        "minimax-h3-image",
        "matrix-game-4.0",
        "gr00t-n1.7-3b",
    ] {
        assert!(seeded().entry(id).is_none(), "{id} has an entry");
    }
    // The one exception: a safetensors checkpoint served by an external
    // operator is listed because no node is meant to load it.
    for e in seeded().entries() {
        if matches!(e.model.loader(), Loader::External(_)) {
            assert!(matches!(e.model, ModelSpec::Safetensors(_)), "{}", e.id());
        }
    }
}
