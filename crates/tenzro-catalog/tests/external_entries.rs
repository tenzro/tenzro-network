//! Entries served by an external operator: pinned and listed, never served
//! by a node.

use tenzro_catalog::*;

fn seeded() -> Catalog {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("seed");
    let entries = read_entries(&dir).expect("the seed parses");
    let (catalog, errors) = Catalog::build(entries);
    assert!(errors.is_empty(), "seed entries refused: {errors:?}");
    catalog
}

#[test]
fn ergo_mxfp4_pins_every_shard_at_one_commit() {
    let catalog = seeded();
    let e = catalog.entry("amazon-ergo-mxfp4").expect("the entry exists");
    let ModelSpec::Safetensors(m) = &e.model else {
        panic!("not a safetensors entry")
    };
    assert_eq!(m.hf_repo, "Amazon-FMR/Ergo");
    assert_eq!(m.quantization, "MXFP4");
    assert_eq!(m.min_accelerator_gb, 640);
    assert!(m.description.contains("Untested by the Tenzro team"));
    assert!(!e.gated);
    let shards: Vec<_> = e
        .components
        .iter()
        .filter(|c| c.path.ends_with(".safetensors"))
        .collect();
    assert_eq!(shards.len(), 65);
    // The size is the sum of the shards, 626,061,868,552 bytes, not the
    // repository's usedStorage (626,100,459,794), which also counts the PDF,
    // image and tokenizer files.
    assert_eq!(m.size_bytes, 626_061_868_552);
    assert_eq!(shards.iter().map(|c| c.size).sum::<u64>(), m.size_bytes);
    for c in &e.components {
        assert_eq!(c.repo, "Amazon-FMR/Ergo");
        assert_eq!(
            c.revision(),
            Some("6c3135eb42c8ef2ae46eb693e1a503f57432ff26")
        );
    }
    let sibling = catalog.entry("amazon-ergo").expect("the ds4 entry");
    assert_eq!(e.licence, sibling.licence);
}

/// A node never serves an externally served entry: the loader says so, no
/// GGUF description or registry row exists for it, and it downloads nothing.
#[test]
fn a_node_has_nothing_to_serve_for_an_external_entry() {
    let catalog = seeded();
    let e = catalog.entry("amazon-ergo-mxfp4").unwrap();
    match e.model.loader() {
        Loader::External(by) => assert!(by.contains("vLLM or SGLang"), "{by}"),
        other => panic!("{other:?}"),
    }
    assert!(e.gguf().is_none());
    assert!(e.model_info(tenzro_types::Address::zero()).is_none());
    assert!(e.downloads().is_empty());
    assert_eq!(e.model.engine(), "safetensors");
}

/// The serve path asks serve_refusal first, before any download or load, so
/// this is the refusal a serve of the entry returns; no model or GPU needed.
#[test]
fn serving_an_external_entry_is_refused_before_anything_is_fetched() {
    let catalog = seeded();
    let msg = catalog
        .entry("amazon-ergo-mxfp4")
        .unwrap()
        .serve_refusal()
        .expect("refused");
    assert!(msg.contains("amazon-ergo-mxfp4"), "{msg}");
    assert!(msg.contains("served externally"), "{msg}");
    for e in catalog.entries() {
        if !matches!(e.model, ModelSpec::Safetensors(_)) {
            assert!(e.serve_refusal().is_none(), "{} is refused", e.id());
        }
    }
}

/// Only the external variant is exempt from having a node loader; any other
/// entry that resolves to no loader is still a failure.
#[test]
fn only_external_entries_are_exempt_from_the_loader_rule() {
    let catalog = seeded();
    for e in catalog.entries() {
        match e.model.loader() {
            Loader::Missing(why) => panic!("{}: {why}", e.id()),
            Loader::External(_) => assert!(
                matches!(e.model, ModelSpec::Safetensors(_)),
                "{} is external but not a safetensors entry",
                e.id()
            ),
            _ => {}
        }
    }
}

#[test]
fn a_safetensors_entry_whose_shards_do_not_add_up_is_refused() {
    let catalog = seeded();
    let mut e = catalog.entry("amazon-ergo-mxfp4").unwrap().clone();
    if let ModelSpec::Safetensors(m) = &mut e.model {
        m.size_bytes += 1;
    }
    assert!(e.validate().is_err());
}
