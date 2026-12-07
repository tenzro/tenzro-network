//! The release log: an append-only Merkle tree of release records with
//! signed checkpoints, so a release that was signed for one machine only
//! cannot stay unseen.
//!
//! The layout is C2SP `tlog-tiles` (<https://c2sp.org/tlog-tiles>), which is
//! plain files any web host or mirror serves:
//!
//! ```text
//! checkpoint                  the signed tree head (C2SP tlog-checkpoint, a signed note)
//! tile/entries/<N>[.p/<W>]    the records, 256 to a bundle, each with a big-endian u16 length
//! tile/<L>/<N>[.p/<W>]        the tree's hashes, 256 to a tile
//! ```
//!
//! The tree is RFC 6962's (SHA-256, `0x00` before a leaf, `0x01` before a
//! node). The checkpoint is a C2SP signed note signed with ML-DSA-65; the
//! key a machine trusts is the note verifier key its trusted keys file names
//! in `release_log`.
//!
//! A machine told to ask for the log ([`audit`]) reads the checkpoint and
//! every record, computes the tree head itself and compares it with the
//! signed one, checks that the log it saw last time is a prefix of this one,
//! and looks for the record of the release it is about to install. The log
//! holds one small record per release, so reading it whole costs little and
//! leaves nothing to trust but the log key. [`inclusion_proof`] and
//! [`consistency_proof`] make the compact RFC 6962 proofs for anybody who
//! wants to check one record without the log.
//!
//! Nothing here touches the disk or the network.

use base64::Engine as _;
use tenzro_crypto::pq::{
    ML_DSA_65_SEED_LEN, ML_DSA_65_SIG_LEN, ML_DSA_65_VK_LEN, MlDsaSigningKey, ml_dsa_verify,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::manifest::Version;

/// The `spec` of a release record.
pub const RECORD_SPEC: &str = "tenzro-release-log/1";
/// Hashes in a full tile and records in a full bundle (C2SP tlog-tiles).
pub const TILE_WIDTH: usize = 256;
/// Largest record. A release record is a few hundred bytes.
pub const MAX_ENTRY_BYTES: usize = 1024;
/// Largest checkpoint read: the log's signature and room for witnesses' ones.
pub const MAX_CHECKPOINT_BYTES: usize = 64 * 1024;
/// Largest entry bundle read.
pub const MAX_BUNDLE_BYTES: usize = TILE_WIDTH * (2 + MAX_ENTRY_BYTES);
/// Largest log a machine reads whole before an update.
pub const MAX_LOG_ENTRIES: u64 = 16_384;

/// The signature type of the log's note key. C2SP signed-note assigns no
/// identifier byte to an ML-DSA-65 log signature, so the type is `0xff`, its
/// byte for types it does not assign, followed by this name. In a key id and
/// a verifier key it stands where the one-byte type of an assigned scheme
/// stands.
const NOTE_ML_DSA_65: &[u8] = b"\xfftenzro/release-log/ml-dsa-65";
/// The FIPS 204 context of a note signature.
const NOTE_CONTEXT: &[u8] = b"tenzro/update/release-log";

pub type Hash = [u8; 32];

/// Why a release log was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LogReject {
    #[error("the release log checkpoint is not well-formed: {0}")]
    Checkpoint(String),
    #[error("the release log checkpoint is not signed by the log key this machine trusts ({0})")]
    Unsigned(String),
    #[error("a release log entry bundle is not well-formed: {0}")]
    Bundle(String),
    #[error(
        "the release log's records do not add up to its signed checkpoint ({0}): the log as served is not the one that was signed"
    )]
    WrongRoot(&'static str),
    #[error(
        "the release log is not an extension of the one this machine saw before (size {seen} then, {now} now): it was rewritten or forked"
    )]
    Fork { seen: u64, now: u64 },
    #[error("the release log holds {size} records, more than the {max} this machine reads")]
    TooLarge { size: u64, max: u64 },
    #[error(
        "release {release} with this {document} document is not in the release log: it was not published for everyone to see"
    )]
    NotLogged {
        release: String,
        document: &'static str,
    },
}

// The tree (RFC 6962 section 2.1).

pub fn leaf_hash(entry: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(entry);
    h.finalize().into()
}

fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// The largest power of two below `n`, for `n` of 2 or more.
fn split(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

/// The Merkle tree hash of the leaves with these hashes.
pub fn tree_root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => Sha256::digest(b"").into(),
        1 => leaves[0],
        n => {
            let k = split(n);
            node_hash(&tree_root(&leaves[..k]), &tree_root(&leaves[k..]))
        }
    }
}

/// The audit path of leaf `index` in the tree of `leaves` (RFC 6962 2.1.1).
/// `index` is below `leaves.len()`.
pub fn inclusion_proof(leaves: &[Hash], index: usize) -> Vec<Hash> {
    fn path(m: usize, d: &[Hash], out: &mut Vec<Hash>) {
        if d.len() <= 1 {
            return;
        }
        let k = split(d.len());
        if m < k {
            path(m, &d[..k], out);
            out.push(tree_root(&d[k..]));
        } else {
            path(m - k, &d[k..], out);
            out.push(tree_root(&d[..k]));
        }
    }
    let mut out = Vec::new();
    path(index, leaves, &mut out);
    out
}

/// The proof that the tree of the first `old` leaves is a prefix of the tree
/// of all of them (RFC 6962 2.1.2). `old` is 1 to `leaves.len()`.
pub fn consistency_proof(leaves: &[Hash], old: usize) -> Vec<Hash> {
    fn sub(m: usize, d: &[Hash], whole: bool, out: &mut Vec<Hash>) {
        if m == d.len() {
            if !whole {
                out.push(tree_root(d));
            }
            return;
        }
        let k = split(d.len());
        if m <= k {
            sub(m, &d[..k], whole, out);
            out.push(tree_root(&d[k..]));
        } else {
            sub(m - k, &d[k..], false, out);
            out.push(tree_root(&d[..k]));
        }
    }
    let mut out = Vec::new();
    sub(old, leaves, true, &mut out);
    out
}

/// Whether `proof` shows the leaf with hash `leaf` at `index` of the tree of
/// `size` leaves with head `root` (RFC 9162, section 2.1.3).
pub fn verify_inclusion(leaf: &Hash, index: u64, size: u64, proof: &[Hash], root: &Hash) -> bool {
    if index >= size {
        return false;
    }
    let (mut node, mut last) = (index, size - 1);
    let mut r = *leaf;
    for p in proof {
        if last == 0 {
            return false;
        }
        if node & 1 == 1 || node == last {
            r = node_hash(p, &r);
            while node & 1 == 0 && node != 0 {
                node >>= 1;
                last >>= 1;
            }
        } else {
            r = node_hash(&r, p);
        }
        node >>= 1;
        last >>= 1;
    }
    last == 0 && r == *root
}

/// Whether `proof` shows the tree of `old_size` leaves with head `old_root`
/// to be a prefix of the tree of `new_size` leaves with head `new_root`
/// (RFC 9162, section 2.1.4).
pub fn verify_consistency(
    old_size: u64,
    old_root: &Hash,
    new_size: u64,
    new_root: &Hash,
    proof: &[Hash],
) -> bool {
    if old_size > new_size {
        return false;
    }
    if old_size == new_size {
        return proof.is_empty() && old_root == new_root;
    }
    if old_size == 0 {
        return proof.is_empty() && *old_root == tree_root(&[]);
    }
    let mut path = Vec::with_capacity(proof.len() + 1);
    if old_size.is_power_of_two() {
        path.push(*old_root);
    }
    path.extend_from_slice(proof);
    let (mut node, mut last) = (old_size - 1, new_size - 1);
    while node & 1 == 1 {
        node >>= 1;
        last >>= 1;
    }
    let Some((first, rest)) = path.split_first() else {
        return false;
    };
    let (mut old, mut new) = (*first, *first);
    for c in rest {
        if last == 0 {
            return false;
        }
        if node & 1 == 1 || node == last {
            old = node_hash(c, &old);
            new = node_hash(c, &new);
            while node & 1 == 0 && node != 0 {
                node >>= 1;
                last >>= 1;
            }
        } else {
            new = node_hash(&new, c);
        }
        node >>= 1;
        last >>= 1;
    }
    last == 0 && old == *old_root && new == *new_root
}

// The files (C2SP tlog-tiles).

/// `n` as tlog-tiles writes a tile index: three digits to a path element,
/// every element but the last starting with `x` (1234067 is `x001/x234/067`).
fn index_path(n: u64) -> String {
    let mut parts = vec![format!("{:03}", n % 1000)];
    let mut rest = n / 1000;
    while rest > 0 {
        parts.push(format!("x{:03}", rest % 1000));
        rest /= 1000;
    }
    parts.reverse();
    parts.join("/")
}

/// The path of tile `n` of `level` (`"entries"`, or a hash tile level) holding `width` items.
pub fn tile_path(level: &str, n: u64, width: usize) -> String {
    let partial = if width < TILE_WIDTH {
        format!(".p/{width}")
    } else {
        String::new()
    };
    format!("tile/{level}/{}{partial}", index_path(n))
}

/// The entry bundles that hold the first `size` records: path and width, in order.
pub fn entry_bundles(size: u64) -> Vec<(String, usize)> {
    let width = TILE_WIDTH as u64;
    let mut out: Vec<(String, usize)> = (0..size / width)
        .map(|n| (tile_path("entries", n, TILE_WIDTH), TILE_WIDTH))
        .collect();
    let rest = (size % width) as usize;
    if rest > 0 {
        out.push((tile_path("entries", size / width, rest), rest));
    }
    out
}

/// The records of one entry bundle that holds `width` of them.
pub fn parse_bundle(bytes: &[u8], width: usize) -> Result<Vec<Vec<u8>>, LogReject> {
    let mut out = Vec::with_capacity(width);
    let mut rest = bytes;
    while !rest.is_empty() {
        let Some((len, tail)) = rest.split_first_chunk::<2>() else {
            return Err(LogReject::Bundle("a length is cut short".into()));
        };
        let len = u16::from_be_bytes(*len) as usize;
        if len > MAX_ENTRY_BYTES || len > tail.len() {
            return Err(LogReject::Bundle(format!("a record of {len} bytes")));
        }
        out.push(tail[..len].to_vec());
        rest = &tail[len..];
    }
    if out.len() != width {
        return Err(LogReject::Bundle(format!(
            "{} records where {width} belong",
            out.len()
        )));
    }
    Ok(out)
}

/// Every file of the log that holds `entries`, as path and content: the
/// entry bundles and the hash tiles of every level. The checkpoint is not
/// among them; it is signed ([`LogSigner::sign`]).
pub fn files(entries: &[Vec<u8>]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for (n, chunk) in entries.chunks(TILE_WIDTH).enumerate() {
        let mut bundle = Vec::new();
        for e in chunk {
            bundle.extend_from_slice(&(e.len() as u16).to_be_bytes());
            bundle.extend_from_slice(e);
        }
        out.push((tile_path("entries", n as u64, chunk.len()), bundle));
    }
    // A hash tile of level L holds the heads of the full subtrees of 256^L leaves.
    let mut hashes: Vec<Hash> = entries.iter().map(|e| leaf_hash(e)).collect();
    let mut level = 0;
    while !hashes.is_empty() {
        for (n, chunk) in hashes.chunks(TILE_WIDTH).enumerate() {
            out.push((
                tile_path(&level.to_string(), n as u64, chunk.len()),
                chunk.concat(),
            ));
        }
        hashes = hashes
            .as_chunks::<TILE_WIDTH>()
            .0
            .iter()
            .map(|tile| tree_root(tile))
            .collect();
        level += 1;
    }
    out
}

// The checkpoint (C2SP signed-note and tlog-checkpoint).

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

fn note_key_id(name: &str, public: &[u8]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update(b"\n");
    h.update(NOTE_ML_DSA_65);
    h.update(public);
    let d = h.finalize();
    [d[0], d[1], d[2], d[3]]
}

fn name_ok(name: &str) -> bool {
    !name.is_empty() && !name.chars().any(|c| c.is_whitespace() || c == '+')
}

/// The key a log signs its checkpoints with, as a machine trusts it: the
/// log's name, which is also the checkpoint's origin line, and its ML-DSA-65
/// public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogKey {
    pub name: String,
    pub public: Vec<u8>,
}

impl LogKey {
    pub fn id(&self) -> [u8; 4] {
        note_key_id(&self.name, &self.public)
    }

    /// From a note verifier key: `<name>+<hex key id>+<base64 of the signature type and the public key>`.
    pub fn parse(vkey: &str) -> Result<Self, String> {
        let bad = || "not a note verifier key (`<name>+<key id>+<base64 key>`)".to_string();
        let mut parts = vkey.trim().splitn(3, '+');
        let (Some(name), Some(id), Some(key)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(bad());
        };
        let key = b64().decode(key).map_err(|_| bad())?;
        let Some(public) = key.strip_prefix(NOTE_ML_DSA_65) else {
            return Err("the log key is not an ML-DSA-65 note key".to_string());
        };
        if public.len() != ML_DSA_65_VK_LEN {
            return Err(bad());
        }
        if !name_ok(name) {
            return Err(bad());
        }
        let key = Self {
            name: name.to_string(),
            public: public.to_vec(),
        };
        if hex::encode(key.id()) != id {
            return Err("the key id is not the one of this name and key".to_string());
        }
        Ok(key)
    }

    /// The note verifier key: what a trusted keys file lists in `release_log`.
    pub fn vkey(&self) -> String {
        let mut key = NOTE_ML_DSA_65.to_vec();
        key.extend_from_slice(&self.public);
        format!(
            "{}+{}+{}",
            self.name,
            hex::encode(self.id()),
            b64().encode(key)
        )
    }
}

/// A tree head: the first three lines of a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub size: u64,
    pub root: Hash,
}

impl Checkpoint {
    /// The checkpoint of the log `origin` holding `entries`.
    pub fn of(origin: &str, entries: &[Vec<u8>]) -> Self {
        let leaves: Vec<Hash> = entries.iter().map(|e| leaf_hash(e)).collect();
        Self {
            origin: origin.to_string(),
            size: entries.len() as u64,
            root: tree_root(&leaves),
        }
    }

    /// The text that is signed.
    pub fn text(&self) -> String {
        format!(
            "{}\n{}\n{}\n",
            self.origin,
            self.size,
            b64().encode(self.root)
        )
    }

    /// Reads a checkpoint's text without checking any signature.
    pub fn parse(text: &str) -> Result<Self, LogReject> {
        let bad = |why: &str| LogReject::Checkpoint(why.to_string());
        let mut lines = text.lines();
        let (Some(origin), Some(size), Some(root)) = (lines.next(), lines.next(), lines.next())
        else {
            return Err(bad("fewer than three lines"));
        };
        if origin.is_empty() {
            return Err(bad("no origin"));
        }
        if size.is_empty()
            || !size.bytes().all(|b| b.is_ascii_digit())
            || (size.len() > 1 && size.starts_with('0'))
        {
            return Err(bad("the size is not a number"));
        }
        let size: u64 = size.parse().map_err(|_| bad("the size is too large"))?;
        let root: Hash = b64()
            .decode(root)
            .ok()
            .and_then(|r| r.try_into().ok())
            .ok_or_else(|| bad("the root hash is not 32 bytes of base64"))?;
        Ok(Self {
            origin: origin.to_string(),
            size,
            root,
        })
    }
}

/// The text of a signed note that `key` signed: everything before the blank
/// line. Signatures by other keys (witnesses) are passed over.
pub fn open_note(note: &[u8], key: &LogKey) -> Result<String, LogReject> {
    let note = std::str::from_utf8(note)
        .map_err(|_| LogReject::Checkpoint("not UTF-8 text".to_string()))?;
    let Some((body, signatures)) = note.rsplit_once("\n\n") else {
        return Err(LogReject::Checkpoint("no signature".to_string()));
    };
    let text = format!("{body}\n");
    let id = key.id();
    let signed = signatures.lines().any(|line| {
        let Some((name, sig)) = line
            .strip_prefix("\u{2014} ")
            .and_then(|l| l.split_once(' '))
        else {
            return false;
        };
        let Ok(sig) = b64().decode(sig) else {
            return false;
        };
        let Some((sig_id, sig)) = sig.split_first_chunk::<4>() else {
            return false;
        };
        name == key.name
            && *sig_id == id
            && sig.len() == ML_DSA_65_SIG_LEN
            && ml_dsa_verify(&key.public, NOTE_CONTEXT, text.as_bytes(), sig).is_ok()
    });
    if !signed {
        return Err(LogReject::Unsigned(key.name.clone()));
    }
    Ok(text)
}

/// The tree head of a checkpoint that `key` signed for its own log.
pub fn open_checkpoint(note: &[u8], key: &LogKey) -> Result<Checkpoint, LogReject> {
    let cp = Checkpoint::parse(&open_note(note, key)?)?;
    if cp.origin != key.name {
        return Err(LogReject::Checkpoint(format!(
            "it is the checkpoint of `{}`, not of `{}`",
            cp.origin, key.name
        )));
    }
    Ok(cp)
}

/// The log's signing key.
pub struct LogSigner {
    key: LogKey,
    signer: MlDsaSigningKey,
}

impl LogSigner {
    fn from_seed(name: &str, seed: &[u8]) -> Result<Self, String> {
        if !name_ok(name) {
            return Err("a log name has no spaces and no `+`".to_string());
        }
        if seed.len() != ML_DSA_65_SEED_LEN {
            return Err("an ML-DSA-65 seed is 32 bytes".to_string());
        }
        let signer = MlDsaSigningKey::from_seed(seed).map_err(|e| e.to_string())?;
        Ok(Self {
            key: LogKey {
                name: name.to_string(),
                public: signer.verifying_key_bytes().to_vec(),
            },
            signer,
        })
    }

    /// From the line [`LogSigner::generate`] returns.
    pub fn from_secret_line(line: &str) -> Result<Self, String> {
        let bad =
            || "not a note signing key (`PRIVATE+KEY+<name>+<key id>+<base64 key>`)".to_string();
        let rest = line.trim().strip_prefix("PRIVATE+KEY+").ok_or_else(bad)?;
        let mut parts = rest.splitn(3, '+');
        let (Some(name), Some(id), Some(key)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(bad());
        };
        let key = b64().decode(key).map_err(|_| bad())?;
        let Some(seed) = key.strip_prefix(NOTE_ML_DSA_65) else {
            return Err(bad());
        };
        let signer = Self::from_seed(name, seed)?;
        if hex::encode(signer.key.id()) != id {
            return Err("the key id is not the one of this name and key".to_string());
        }
        Ok(signer)
    }

    /// The signing key as one line, in the form note tools read:
    /// `PRIVATE+KEY+<name>+<hex key id>+<base64 of the signature type and the seed>`.
    fn secret_line(&self, seed: &[u8]) -> String {
        let mut key = NOTE_ML_DSA_65.to_vec();
        key.extend_from_slice(seed);
        format!(
            "PRIVATE+KEY+{}+{}+{}",
            self.key.name,
            hex::encode(self.key.id()),
            b64().encode(key)
        )
    }

    /// A new key for the log `name`, and the line to keep it as.
    pub fn generate(name: &str) -> Result<(Self, String), String> {
        let mut seed = [0u8; ML_DSA_65_SEED_LEN];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
        let signer = Self::from_seed(name, &seed)?;
        let line = signer.secret_line(&seed);
        Ok((signer, line))
    }

    pub fn key(&self) -> &LogKey {
        &self.key
    }

    /// The signed note of `text`, which ends with a newline.
    pub fn sign_note(&self, text: &str) -> Result<String, String> {
        let sig = self.signer.sign(NOTE_CONTEXT, text.as_bytes());
        let mut blob = self.key.id().to_vec();
        blob.extend_from_slice(&sig);
        Ok(format!(
            "{text}\n\u{2014} {} {}\n",
            self.key.name,
            b64().encode(blob)
        ))
    }

    /// The signed checkpoint of this key's log holding `entries`.
    pub fn sign(&self, entries: &[Vec<u8>]) -> Result<String, String> {
        self.sign_note(&Checkpoint::of(&self.key.name, entries).text())
    }
}

// The records.

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// One release, as the log records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseRecord {
    #[serde(rename = "_type")]
    pub kind: String,
    pub spec: String,
    /// `major.minor.patch`.
    pub release: String,
    /// The source commit the release was built from (hex).
    pub commit: String,
    /// Hex SHA-256 of the release's `SHA256SUMS` file.
    pub sha256sums_sha256: String,
    /// Hex SHA-256 of the `targets` payload, the bytes the release keys signed.
    pub targets_sha256: String,
    /// Hex SHA-256 of the `libraries` payload, when the release has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub libraries_sha256: Option<String>,
}

impl ReleaseRecord {
    pub fn new(
        release: &str,
        commit: &str,
        sha256sums_sha256: String,
        targets_sha256: String,
        libraries_sha256: Option<String>,
    ) -> Result<Self, String> {
        let record = Self {
            kind: "release".to_string(),
            spec: RECORD_SPEC.to_string(),
            release: release.to_string(),
            commit: commit.to_string(),
            sha256sums_sha256,
            targets_sha256,
            libraries_sha256,
        };
        record.check()?;
        Ok(record)
    }

    fn check(&self) -> Result<(), String> {
        if self.kind != "release" || self.spec != RECORD_SPEC {
            return Err("not a release record of this spec".to_string());
        }
        self.release
            .parse::<Version>()
            .map_err(|e| format!("release: {e}"))?;
        if !lower_hex(&self.commit, 40) && !lower_hex(&self.commit, 64) {
            return Err("the commit is its full lower-case hex id".to_string());
        }
        let digests = [&self.sha256sums_sha256, &self.targets_sha256];
        if digests
            .into_iter()
            .chain(self.libraries_sha256.as_ref())
            .any(|d| !lower_hex(d, 64))
        {
            return Err("a digest is not lower-case hex SHA-256".to_string());
        }
        Ok(())
    }

    /// The record as the log holds it.
    pub fn entry(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a release record serialises")
    }

    pub fn from_entry(entry: &[u8]) -> Result<Self, String> {
        let record: Self = serde_json::from_slice(entry).map_err(|e| e.to_string())?;
        record.check()?;
        Ok(record)
    }
}

/// What a machine does with a log before it trusts a release: `note` is the
/// checkpoint as served, `entries` every record up to its size, and `seen`
/// the checkpoint this machine kept from last time.
///
/// Fails closed when the checkpoint is not signed by `key`, when the records
/// do not hash to the signed tree head, and when the log seen last time is
/// not a prefix of this one (a shorter log, or one with a record changed).
/// A kept checkpoint that `key` did not sign belongs to another log key and
/// is passed over: a new log key starts a new history, and the log key
/// changes only with the trusted keys.
///
/// Returns the tree head and the release records; entries that are not
/// release records of this spec count in the tree and are left out.
pub fn audit(
    note: &[u8],
    key: &LogKey,
    entries: &[Vec<u8>],
    seen: Option<&[u8]>,
) -> Result<(Checkpoint, Vec<ReleaseRecord>), LogReject> {
    let cp = open_checkpoint(note, key)?;
    if entries.len() as u64 != cp.size {
        return Err(LogReject::WrongRoot("the number of records"));
    }
    let leaves: Vec<Hash> = entries.iter().map(|e| leaf_hash(e)).collect();
    if tree_root(&leaves) != cp.root {
        return Err(LogReject::WrongRoot("the tree head"));
    }
    if let Some(old) = seen.and_then(|s| open_checkpoint(s, key).ok()) {
        let fork = LogReject::Fork {
            seen: old.size,
            now: cp.size,
        };
        if old.size > cp.size {
            return Err(fork);
        }
        if tree_root(&leaves[..old.size as usize]) != old.root {
            return Err(fork);
        }
    }
    let records = entries
        .iter()
        .filter_map(|e| ReleaseRecord::from_entry(e).ok())
        .collect();
    Ok((cp, records))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(hex_hash: &str) -> Hash {
        hex::decode(hex_hash).unwrap().try_into().unwrap()
    }

    /// The leaves and tree heads of the Certificate Transparency reference
    /// implementation's tests (RFC 6962 trees of 1 to 8 leaves).
    fn ct_leaves() -> Vec<Hash> {
        [
            "",
            "00",
            "10",
            "2021",
            "3031",
            "40414243",
            "5051525354555657",
            "606162636465666768696a6b6c6d6e6f",
        ]
        .iter()
        .map(|l| leaf_hash(&hex::decode(l).unwrap()))
        .collect()
    }

    const CT_ROOTS: [&str; 8] = [
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    ];

    #[test]
    fn tree_heads_are_those_of_the_certificate_transparency_reference_vectors() {
        assert_eq!(
            hex::encode(tree_root(&[])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let leaves = ct_leaves();
        for (n, want) in CT_ROOTS.iter().enumerate() {
            assert_eq!(
                hex::encode(tree_root(&leaves[..=n])),
                *want,
                "size {}",
                n + 1
            );
        }
    }

    #[test]
    fn proofs_are_those_of_the_certificate_transparency_reference_vectors() {
        let leaves = ct_leaves();
        // The audit path of leaf 0 in the tree of 8, and of leaf 5 in the tree of 8.
        assert_eq!(
            inclusion_proof(&leaves, 0),
            vec![
                h("96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"),
                h("5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e"),
                h("6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4"),
            ]
        );
        assert_eq!(
            inclusion_proof(&leaves, 5),
            vec![
                h("bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b"),
                h("ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0"),
                h("d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7"),
            ]
        );
        // The trees of 1, 6 and 2 leaves are prefixes of those of 8, 8 and 5.
        assert_eq!(
            consistency_proof(&leaves, 1),
            vec![
                h("96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7"),
                h("5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e"),
                h("6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4"),
            ]
        );
        assert_eq!(
            consistency_proof(&leaves, 6),
            vec![
                h("0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a"),
                h("ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0"),
                h("d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7"),
            ]
        );
        assert_eq!(
            consistency_proof(&leaves[..5], 2),
            vec![
                h("5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e"),
                h("bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b"),
            ]
        );
    }

    #[test]
    fn every_proof_of_every_small_tree_verifies_and_no_altered_one_does() {
        let leaves: Vec<Hash> = (0u32..70).map(|i| leaf_hash(&i.to_be_bytes())).collect();
        for size in 1..=leaves.len() {
            let tree = &leaves[..size];
            let root = tree_root(tree);
            for index in 0..size {
                let proof = inclusion_proof(tree, index);
                let (i, n) = (index as u64, size as u64);
                assert!(
                    verify_inclusion(&tree[index], i, n, &proof, &root),
                    "{index} in {size}"
                );
                // Another leaf, another place, a shorter or a changed proof: all refused.
                assert!(!verify_inclusion(&leaf_hash(b"other"), i, n, &proof, &root));
                if size > 1 {
                    assert!(!verify_inclusion(
                        &tree[index],
                        (i + 1) % n,
                        n,
                        &proof,
                        &root
                    ));
                    assert!(!verify_inclusion(&tree[index], i, n, &proof[1..], &root));
                    let mut bent = proof.clone();
                    bent[0][0] ^= 1;
                    assert!(!verify_inclusion(&tree[index], i, n, &bent, &root));
                }
            }
            for old in 1..=size {
                let old_root = tree_root(&tree[..old]);
                let proof = consistency_proof(tree, old);
                let (m, n) = (old as u64, size as u64);
                assert!(
                    verify_consistency(m, &old_root, n, &root, &proof),
                    "{old} in {size}"
                );
                // A log with one early record changed is not an extension.
                let mut rewritten = tree.to_vec();
                rewritten[0] = leaf_hash(b"rewritten");
                let forged = tree_root(&rewritten);
                assert!(!verify_consistency(
                    m,
                    &old_root,
                    n,
                    &forged,
                    &consistency_proof(&rewritten, old)
                ));
                if old < size {
                    assert!(!verify_consistency(m, &old_root, n, &root, &proof[1..]));
                    assert!(!verify_consistency(n, &root, m, &old_root, &proof));
                }
            }
        }
        assert!(verify_consistency(
            0,
            &tree_root(&[]),
            5,
            &tree_root(&leaves[..5]),
            &[]
        ));
        assert!(!verify_inclusion(&leaves[0], 0, 0, &[], &tree_root(&[])));
    }

    #[test]
    fn tiles_are_laid_out_as_tlog_tiles_says() {
        assert_eq!(index_path(0), "000");
        assert_eq!(index_path(67), "067");
        assert_eq!(index_path(1234067), "x001/x234/067");
        assert_eq!(tile_path("entries", 0, 3), "tile/entries/000.p/3");
        assert_eq!(tile_path("0", 1, 256), "tile/0/001");
        assert_eq!(
            entry_bundles(515),
            vec![
                ("tile/entries/000".to_string(), 256),
                ("tile/entries/001".to_string(), 256),
                ("tile/entries/002.p/3".to_string(), 3),
            ]
        );
        assert!(entry_bundles(0).is_empty());

        let entries: Vec<Vec<u8>> = (0u32..515)
            .map(|i| format!("record {i}").into_bytes())
            .collect();
        let files: std::collections::BTreeMap<String, Vec<u8>> =
            files(&entries).into_iter().collect();
        let names: Vec<&str> = files.keys().map(String::as_str).collect();
        assert_eq!(
            names,
            [
                "tile/0/000",
                "tile/0/001",
                "tile/0/002.p/3",
                "tile/1/000.p/2",
                "tile/entries/000",
                "tile/entries/001",
                "tile/entries/002.p/3",
            ]
        );
        // Bundles read back to the records; a level 0 tile is the leaf hashes; a
        // level 1 tile is the heads of the full tiles below it.
        let mut read = Vec::new();
        for (path, width) in entry_bundles(515) {
            read.extend(parse_bundle(&files[&path], width).unwrap());
        }
        assert_eq!(read, entries);
        let leaves: Vec<Hash> = entries.iter().map(|e| leaf_hash(e)).collect();
        assert_eq!(files["tile/0/001"], leaves[256..512].concat());
        assert_eq!(
            files["tile/1/000.p/2"],
            [tree_root(&leaves[..256]), tree_root(&leaves[256..512])].concat()
        );
        // A bundle with a record missing, a length cut short or bytes left over is refused.
        let bundle = &files["tile/entries/002.p/3"];
        assert!(parse_bundle(bundle, 4).is_err());
        assert!(parse_bundle(&bundle[..bundle.len() - 1], 3).is_err());
        assert!(parse_bundle(&[bundle.as_slice(), &[0u8][..]].concat(), 3).is_err());
    }

    /// The example of the Go `sumdb/note` package is signed with Ed25519
    /// (signature type `0x01`): a well-formed note of a scheme the release
    /// log does not use. Its key is no log key, and its signature opens
    /// nothing under a log key of the same name.
    #[test]
    fn an_ed25519_note_key_is_not_a_log_key() {
        assert!(
            LogKey::parse("PeterNeumann+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW")
                .is_err()
        );
        let (log, _) = LogSigner::generate("PeterNeumann").unwrap();
        let text = "If you think cryptography is the answer to your problem,\nthen you don't know what your problem is.\n";
        let note = format!(
            "{text}\n\u{2014} PeterNeumann x08go/ZJkuBS9UG/SffcvIAQxVBtiFupLLr8pAcElZInNIuGUgYN1FFYC2pZSNXgKvqfqdngotpRZb6KE6RyyBwJnAM=\n"
        );
        assert_eq!(
            open_note(note.as_bytes(), log.key()),
            Err(LogReject::Unsigned("PeterNeumann".into()))
        );
        let signed = log.sign_note(text).unwrap();
        assert_eq!(open_note(signed.as_bytes(), log.key()).unwrap(), text);
        let altered = signed.replace("answer", "Answer");
        assert_eq!(
            open_note(altered.as_bytes(), log.key()),
            Err(LogReject::Unsigned("PeterNeumann".into()))
        );
    }

    fn record(release: &str, n: u8) -> ReleaseRecord {
        ReleaseRecord::new(
            release,
            &hex::encode([n; 20]),
            hex::encode([n; 32]),
            hex::encode([n.wrapping_add(1); 32]),
            None,
        )
        .unwrap()
    }

    #[test]
    fn a_checkpoint_is_a_signed_note_only_its_own_log_key_opens() {
        let (log, line) = LogSigner::generate("example.org/releases").unwrap();
        let entries = vec![record("0.2.2", 1).entry(), record("0.2.3", 2).entry()];
        let note = log.sign(&entries).unwrap();
        let mut lines = note.lines();
        assert_eq!(lines.next(), Some("example.org/releases"));
        assert_eq!(lines.next(), Some("2"));
        assert_eq!(lines.nth(1), Some(""));
        assert!(
            lines
                .next()
                .unwrap()
                .starts_with("\u{2014} example.org/releases ")
        );

        // The trusted keys entry and the key file read back to the same key.
        let key = LogKey::parse(&log.key().vkey()).unwrap();
        assert_eq!(&key, log.key());
        assert_eq!(LogSigner::from_secret_line(&line).unwrap().key(), &key);
        assert!(line.starts_with("PRIVATE+KEY+example.org/releases+"));
        assert!(LogKey::parse("example.org/releases+00000000+AQ==").is_err());
        assert!(LogSigner::generate("a name").is_err());

        let cp = open_checkpoint(note.as_bytes(), &key).unwrap();
        assert_eq!(cp, Checkpoint::of("example.org/releases", &entries));
        // Another key of the same name, a changed size, and another log's checkpoint under this key.
        let other = LogSigner::generate("example.org/releases").unwrap().0;
        assert!(matches!(
            open_checkpoint(note.as_bytes(), other.key()),
            Err(LogReject::Unsigned(_))
        ));
        let resized = note.replacen("\n2\n", "\n3\n", 1);
        assert!(matches!(
            open_checkpoint(resized.as_bytes(), &key),
            Err(LogReject::Unsigned(_))
        ));
        let elsewhere = log
            .sign_note(&Checkpoint::of("example.org/other", &entries).text())
            .unwrap();
        assert!(matches!(
            open_checkpoint(elsewhere.as_bytes(), &key),
            Err(LogReject::Checkpoint(_))
        ));
        assert!(Checkpoint::parse("o\n01\nAAAA\n").is_err());
    }

    #[test]
    fn an_audit_takes_a_log_that_grew_and_refuses_one_that_was_rewritten() {
        let log = LogSigner::generate("example.org/releases").unwrap().0;
        let key = log.key();
        let first = vec![record("0.2.1", 1).entry(), record("0.2.2", 2).entry()];
        let seen = log.sign(&first).unwrap();
        let (cp, records) = audit(seen.as_bytes(), key, &first, None).unwrap();
        assert_eq!(cp.size, 2);
        assert_eq!(records, [record("0.2.1", 1), record("0.2.2", 2)]);

        // It grew: the checkpoint kept from last time is a prefix.
        let mut grown = first.clone();
        grown.push(b"an entry of some later kind".to_vec());
        grown.push(record("0.2.3", 3).entry());
        let note = log.sign(&grown).unwrap();
        let (cp, records) = audit(note.as_bytes(), key, &grown, Some(seen.as_bytes())).unwrap();
        assert_eq!((cp.size, records.len()), (4, 3));

        // The records served are not the ones signed.
        let mut swapped = grown.clone();
        swapped[3] = record("0.2.3", 9).entry();
        assert_eq!(
            audit(note.as_bytes(), key, &swapped, None).unwrap_err(),
            LogReject::WrongRoot("the tree head")
        );
        assert_eq!(
            audit(note.as_bytes(), key, &grown[..3], None).unwrap_err(),
            LogReject::WrongRoot("the number of records")
        );
        // A log signed by its key but with an old record changed, or shorter than the one seen: a fork.
        let mut rewritten = grown.clone();
        rewritten[1] = record("0.2.2", 7).entry();
        let forked = log.sign(&rewritten).unwrap();
        assert_eq!(
            audit(forked.as_bytes(), key, &rewritten, Some(seen.as_bytes())).unwrap_err(),
            LogReject::Fork { seen: 2, now: 4 }
        );
        assert_eq!(
            audit(seen.as_bytes(), key, &first, Some(note.as_bytes())).unwrap_err(),
            LogReject::Fork { seen: 4, now: 2 }
        );
        // The same forked log is taken by a machine that never saw the first: what
        // a machine alone cannot see, anybody comparing checkpoints can.
        audit(forked.as_bytes(), key, &rewritten, None).unwrap();
    }

    #[test]
    fn a_release_record_names_a_release_a_commit_and_digests() {
        let r = record("0.2.3", 4);
        assert_eq!(ReleaseRecord::from_entry(&r.entry()).unwrap(), r);
        assert!(r.entry().len() < MAX_ENTRY_BYTES);
        let d = hex::encode([1u8; 32]);
        let c = hex::encode([1u8; 20]);
        assert!(ReleaseRecord::new("0.2", &c, d.clone(), d.clone(), None).is_err());
        assert!(ReleaseRecord::new("0.2.3", "abc123", d.clone(), d.clone(), None).is_err());
        assert!(ReleaseRecord::new("0.2.3", &c, "AB".repeat(32), d.clone(), None).is_err());
        assert!(ReleaseRecord::new("0.2.3", &c, d.clone(), d.clone(), Some("12".into())).is_err());
        ReleaseRecord::new("0.2.3", &c, d.clone(), d.clone(), Some(d)).unwrap();
        assert!(ReleaseRecord::from_entry(br#"{"_type":"release"}"#).is_err());
    }
}
