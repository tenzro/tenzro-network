//! The signed update metadata `tenzro update` trusts, and the checks on it.
//!
//! A TUF-style pair of signed documents, both in the envelope below:
//!
//! - **timestamp** (short-lived): which `targets` document is current, and
//!   until when this statement may be believed. Signed by an online key, so a
//!   stolen or lagging mirror cannot keep serving a stale `targets` for long
//!   (freeze attack).
//! - **targets** (long-lived): the release, its class, and every file with its
//!   length and SHA-256. Signed by the release keys. Its `version` is a number
//!   that only ever goes up (rollback attack).
//!
//! Each role lists its keys and how many of them must sign: a threshold, 1
//! unless the trusted keys file says more. A change of keys or thresholds is
//! a **root** document: the next trusted keys file, signed to the thresholds
//! of the release keys it replaces ([`rotate`]), so one stolen key cannot
//! change who is trusted.
//!
//! The release keys' documents (`targets`, `libraries` and a root document)
//! carry two kinds of signature, both always required: ML-DSA-65 (FIPS 204),
//! added with [`add_ml_dsa_signature`] (`tenzro release ml-dsa sign`), and
//! SLH-DSA-SHAKE-192s (FIPS 205), added with [`add_slh_dsa_signature`]
//! (`tenzro release slh-dsa sign`). Forging a release takes a break of a
//! lattice scheme and of a hash-based one. A `timestamp` names a `targets`
//! document by hash and is signed often: it carries ML-DSA-65 alone. No other
//! signature scheme counts for anything. The format is `tenzro-update/3`; a
//! document of another format verifies under no domain of this one and is
//! refused.
//!
//! The format is documented in `docs/UPDATE-MANIFEST.md`.
//!
//! Nothing here touches the disk or the network: callers hand in bytes, and
//! the verdict is a value. That is what makes it testable and keeps every
//! check ahead of the first write.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tenzro_crypto::pq::{ML_DSA_65_VK_LEN, MlDsaSigningKey, ml_dsa_verify};
use tenzro_crypto::slh_dsa::{
    SLH_DSA_PARAMETER_SET, SLH_DSA_PK_LEN, SlhDsaSigningKey, context, slh_dsa_verify,
};

use super::tlog;

/// The FIPS 204 context of the ML-DSA-65 signatures on update documents; the
/// signed bytes start with the document's own domain.
pub const ML_DSA_CONTEXT: &[u8] = b"tenzro/update/ml-dsa";

pub const SPEC: &str = "tenzro-update/3";
const TIMESTAMP_DOMAIN: &[u8] = b"tenzro-update/3\ntimestamp\n";
const TARGETS_DOMAIN: &[u8] = b"tenzro-update/3\ntargets\n";
const LIBRARIES_DOMAIN: &[u8] = b"tenzro-update/3\nlibraries\n";
const ROOT_DOMAIN: &[u8] = b"tenzro-update/3\nroot\n";

/// Largest `timestamp.json` / `targets.json` read from a channel.
pub const MAX_TIMESTAMP_BYTES: usize = 64 * 1024;
pub const MAX_TARGETS_BYTES: usize = 1024 * 1024;
pub const MAX_LIBRARIES_BYTES: usize = 1024 * 1024;
/// Largest root document (`<n>.root.json`) read from a channel: the next
/// keys file and the signatures of the outgoing and the incoming keys, at
/// about 40 kB for each holder's pair.
pub const MAX_ROOT_BYTES: usize = 1024 * 1024;
/// How many key-set changes one run follows, one after the other.
pub const MAX_ROOT_ROTATIONS: usize = 32;
/// Most library files and links a libraries document lists.
pub const MAX_LIBRARY_ENTRIES: usize = 256;
/// Largest single file a manifest may list.
pub const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// A timestamp may be issued at most this far ahead of the local clock.
pub const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;
/// Longest a timestamp may claim to be valid for.
pub const MAX_TIMESTAMP_LIFETIME_MS: u64 = 7 * 24 * 3600 * 1000;
/// The binaries a release may name. Nothing else is ever written.
pub const ALLOWED_NAMES: [&str; 2] = ["tenzro", "tenzro-node"];

/// Why metadata was refused. Each one names the attack or the fault.
#[derive(Debug, thiserror::Error)]
pub enum Reject {
    #[error("{0} is not a well-formed update document: {1}")]
    Malformed(&'static str, String),
    #[error(
        "trusted keys number {got} was offered where number {expected} comes next: a key set changes one step at a time"
    )]
    RootVersion { got: u64, expected: u64 },
    #[error(
        "no key is trusted for the {0} role, so nothing verifies; add one to the trusted keys file"
    )]
    NoKeys(&'static str),
    #[error(
        "the {document} carries {valid} valid ML-DSA-65 signature(s) by distinct keys this machine trusts, and its trusted keys file asks for {required}"
    )]
    TooFewMlDsaSignatures {
        document: &'static str,
        valid: usize,
        required: usize,
    },
    #[error(
        "the {document} carries {valid} valid SLH-DSA signature(s) by distinct keys this machine trusts, and its trusted keys file asks for {required}: a release is signed with both ML-DSA-65 and SLH-DSA"
    )]
    TooFewSlhDsaSignatures {
        document: &'static str,
        valid: usize,
        required: usize,
    },
    #[error(
        "the timestamp expired at {expired_ms} (now {now_ms}): the channel is serving stale metadata"
    )]
    Expired { expired_ms: u64, now_ms: u64 },
    #[error("the timestamp was issued in the future (clock skew over {} s)", MAX_CLOCK_SKEW_MS / 1000)]
    IssuedInFuture,
    #[error(
        "timestamp number {got} is lower than {seen}, which this machine already saw: refusing a replayed timestamp"
    )]
    TimestampRollback { got: u64, seen: u64 },
    #[error("the targets document does not match the signed timestamp ({0})")]
    TargetsMismatch(&'static str),
    #[error(
        "manifest number {got} is lower than {installed}, which is installed: refusing a rollback"
    )]
    ManifestRollback { got: u64, installed: u64 },
    #[error("release {release} is older than the installed {installed}: refusing a downgrade")]
    ReleaseRollback { release: String, installed: String },
    #[error("the libraries document is not the one of the verified targets document ({0})")]
    LibrariesMismatch(&'static str),
}

fn malformed(what: &'static str, why: impl fmt::Display) -> Reject {
    Reject::Malformed(what, why.to_string())
}

/// `major.minor.patch`, digits only. Pre-release tags are not releases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u64, pub u64, pub u64);

impl FromStr for Version {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let mut it = s.split('.');
        let mut n = || -> Result<u64, String> {
            let p = it
                .next()
                .ok_or_else(|| format!("{s:?} is not major.minor.patch"))?;
            if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("{s:?} is not major.minor.patch"));
            }
            p.parse()
                .map_err(|_| format!("{s:?} is not major.minor.patch"))
        };
        let v = Version(n()?, n()?, n()?);
        if it.next().is_some() {
            return Err(format!("{s:?} is not major.minor.patch"));
        }
        Ok(v)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

impl Version {
    /// How many releases `self` is behind `latest`. Within one `major.minor`
    /// that is the patch difference. Across a minor or major line the release
    /// list is not in the manifest, so the answer is 2: more than one.
    pub fn releases_behind(&self, latest: &Version) -> u64 {
        if latest <= self {
            0
        } else if (self.0, self.1) == (latest.0, latest.1) {
            latest.2 - self.2
        } else {
            2
        }
    }
}

/// The signed envelope both documents travel in.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    /// Base64 of the exact bytes that were signed.
    pub payload: String,
    pub signatures: Vec<Signature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    /// [`ml_dsa_key_id`] or [`slh_dsa_key_id`] of the signer's public key:
    /// the id names the scheme as well as the key.
    pub keyid: String,
    /// Hex of the signature over `domain || payload`: ML-DSA-65 under the
    /// context `tenzro/update/ml-dsa`, or SLH-DSA-SHAKE-192s under the
    /// context `tenzro/update/slh-dsa`.
    pub sig: String,
}

/// The key id of an ML-DSA-65 public key: hex SHA-256 of `ML-DSA-65`, a
/// newline and the key, so the id also names the scheme.
pub fn ml_dsa_key_id(public_key: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"ML-DSA-65\n");
    h.update(public_key);
    hex::encode(h.finalize())
}

/// The key id of an SLH-DSA public key: hex SHA-256 of the parameter set's
/// name, a newline and the key, so the id also names the scheme.
pub fn slh_dsa_key_id(public_key: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(SLH_DSA_PARAMETER_SET.as_bytes());
    h.update(b"\n");
    h.update(public_key);
    hex::encode(h.finalize())
}

/// The keys this machine trusts, by role, and how many of a role's keys must
/// sign (TUF's model: a role is a key set and a threshold). A role that
/// lists no key fails closed: nothing it would have to sign verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustRoot {
    /// The number of this key set. A change of keys or thresholds arrives as
    /// a root document carrying exactly the next number ([`rotate`]).
    pub version: u64,
    /// ML-DSA-65 public keys of the release holders. `targets`, `libraries`
    /// and the root document that replaces this key set are taken only when
    /// `targets_ml_dsa_threshold` of these keys signed them and
    /// `targets_slh_dsa_threshold` of the `targets_slh_dsa` keys signed the
    /// same bytes.
    pub targets_ml_dsa: Vec<Vec<u8>>,
    /// How many distinct `targets_ml_dsa` keys must sign.
    pub targets_ml_dsa_threshold: usize,
    /// SLH-DSA-SHAKE-192s public keys of the release holders: the second
    /// signature every release document carries.
    pub targets_slh_dsa: Vec<Vec<u8>>,
    /// How many distinct `targets_slh_dsa` keys must sign.
    pub targets_slh_dsa_threshold: usize,
    /// ML-DSA-65 public keys of the timestamp role.
    pub timestamp_ml_dsa: Vec<Vec<u8>>,
    /// How many distinct `timestamp_ml_dsa` keys must sign.
    pub timestamp_ml_dsa_threshold: usize,
    /// The key of the release log (`tlog`). `None`, the default, asks for
    /// no log. When one is named, a release is taken only when its record
    /// is in the log the channel serves under a checkpoint this key signed,
    /// and that log extends the one this machine saw before.
    pub release_log: Option<tlog::LogKey>,
}

fn first_version() -> u64 {
    1
}

fn one_signature() -> usize {
    1
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustRootFile {
    #[serde(default = "first_version")]
    version: u64,
    #[serde(default)]
    targets_ml_dsa: Vec<String>,
    #[serde(default = "one_signature")]
    targets_ml_dsa_threshold: usize,
    #[serde(default)]
    targets_slh_dsa: Vec<String>,
    #[serde(default = "one_signature")]
    targets_slh_dsa_threshold: usize,
    #[serde(default)]
    timestamp_ml_dsa: Vec<String>,
    #[serde(default = "one_signature")]
    timestamp_ml_dsa_threshold: usize,
    /// The release log's note verifier key (`<name>+<key id>+<base64 key>`).
    #[serde(default)]
    release_log: Option<String>,
}

/// A signature scheme of the update metadata.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    MlDsa65,
    SlhDsa,
}

impl Scheme {
    fn name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ML-DSA-65",
            Self::SlhDsa => SLH_DSA_PARAMETER_SET,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::MlDsa65 => ML_DSA_65_VK_LEN,
            Self::SlhDsa => SLH_DSA_PK_LEN,
        }
    }

    fn key_id(self, key: &[u8]) -> String {
        match self {
            Self::MlDsa65 => ml_dsa_key_id(key),
            Self::SlhDsa => slh_dsa_key_id(key),
        }
    }

    fn verifies(self, key: &[u8], message: &[u8], hex_sig: &str) -> bool {
        let Ok(sig) = hex::decode(hex_sig) else {
            return false;
        };
        match self {
            Self::MlDsa65 => ml_dsa_verify(key, ML_DSA_CONTEXT, message, &sig).is_ok(),
            Self::SlhDsa => slh_dsa_verify(key, context::UPDATE_METADATA, message, &sig).is_ok(),
        }
    }

    /// The keys a trusted keys file lists for a role of this scheme.
    fn keys(self, listed: &[String]) -> Result<Vec<Vec<u8>>, Reject> {
        listed
            .iter()
            .map(|h| {
                let k = hex::decode(h).map_err(|e| malformed("trusted keys file", e))?;
                if k.len() != self.key_len() {
                    return Err(malformed(
                        "trusted keys file",
                        format!("not an {} public key", self.name()),
                    ));
                }
                Ok(k)
            })
            .collect()
    }
}

/// A role of a trusted keys file can be satisfied and cannot be satisfied by
/// one key twice: no key is listed twice, and the threshold is at least 1
/// and no more than the keys listed. A role that lists no key is left to
/// fail closed when a document is checked against it.
fn check_role(role: &str, keys: &[Vec<u8>], threshold: usize) -> Result<(), Reject> {
    let distinct: BTreeSet<&[u8]> = keys.iter().map(Vec::as_slice).collect();
    if distinct.len() != keys.len() {
        return Err(malformed(
            "trusted keys file",
            format!("the {role} role lists a key twice"),
        ));
    }
    if threshold == 0 || (!keys.is_empty() && threshold > keys.len()) {
        return Err(malformed(
            "trusted keys file",
            format!(
                "the {role} role asks for {threshold} signature(s) and lists {} key(s)",
                keys.len()
            ),
        ));
    }
    Ok(())
}

impl TrustRoot {
    /// The key set built into the binary. It lists no key, so a machine
    /// without a trusted keys file refuses every release (see
    /// `docs/UPDATE-MANIFEST.md`).
    pub fn embedded() -> Self {
        Self {
            version: 1,
            targets_ml_dsa: Vec::new(),
            targets_ml_dsa_threshold: 1,
            targets_slh_dsa: Vec::new(),
            targets_slh_dsa_threshold: 1,
            timestamp_ml_dsa: Vec::new(),
            timestamp_ml_dsa_threshold: 1,
            release_log: None,
        }
    }

    /// `{"targets_ml_dsa": [<hex ML-DSA-65 key>...], "targets_slh_dsa":
    /// [<hex SLH-DSA-SHAKE-192s key>...], "timestamp_ml_dsa": [<hex ML-DSA-65
    /// key>...]}`, and optionally `"version"`, a `"<role>_threshold"` for
    /// each role (each 1 when absent) and `"release_log"`, the key of the
    /// release log to ask for. Any other field is refused.
    /// A file replaces the embedded root whole.
    pub fn from_json(bytes: &[u8]) -> Result<Self, Reject> {
        let f: TrustRootFile =
            serde_json::from_slice(bytes).map_err(|e| malformed("trusted keys file", e))?;
        if f.version == 0 {
            return Err(malformed("trusted keys file", "version 0"));
        }
        let release_log = f
            .release_log
            .as_deref()
            .map(tlog::LogKey::parse)
            .transpose()
            .map_err(|e| malformed("trusted keys file", format!("release_log: {e}")))?;
        let root = Self {
            version: f.version,
            targets_ml_dsa: Scheme::MlDsa65.keys(&f.targets_ml_dsa)?,
            targets_ml_dsa_threshold: f.targets_ml_dsa_threshold,
            targets_slh_dsa: Scheme::SlhDsa.keys(&f.targets_slh_dsa)?,
            targets_slh_dsa_threshold: f.targets_slh_dsa_threshold,
            timestamp_ml_dsa: Scheme::MlDsa65.keys(&f.timestamp_ml_dsa)?,
            timestamp_ml_dsa_threshold: f.timestamp_ml_dsa_threshold,
            release_log,
        };
        for role in root.release_roles().into_iter().chain([root.timestamp_role()]) {
            check_role(role.name, role.keys, role.threshold)?;
        }
        Ok(root)
    }

    /// The two roles that sign a release document, both always.
    fn release_roles(&self) -> [Role<'_>; 2] {
        [
            Role {
                name: "targets_ml_dsa",
                scheme: Scheme::MlDsa65,
                keys: &self.targets_ml_dsa,
                threshold: self.targets_ml_dsa_threshold,
            },
            Role {
                name: "targets_slh_dsa",
                scheme: Scheme::SlhDsa,
                keys: &self.targets_slh_dsa,
                threshold: self.targets_slh_dsa_threshold,
            },
        ]
    }

    fn timestamp_role(&self) -> Role<'_> {
        Role {
            name: "timestamp_ml_dsa",
            scheme: Scheme::MlDsa65,
            keys: &self.timestamp_ml_dsa,
            threshold: self.timestamp_ml_dsa_threshold,
        }
    }
}

/// A role as a document is checked against it.
#[derive(Clone, Copy)]
struct Role<'a> {
    name: &'static str,
    scheme: Scheme,
    keys: &'a [Vec<u8>],
    threshold: usize,
}

fn b64(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| e.to_string())
}

/// Opens an envelope and checks that every one of `roles` signed it: for
/// each, as many distinct keys of the role as its threshold asks made a
/// valid signature of the role's scheme over `domain || payload`. A key
/// counts once however many signatures it made, and a signature that is not
/// by a listed key, under that key's id and of its scheme, counts for
/// nothing. A role with no key refuses the document before anything is
/// parsed. Returns the payload bytes.
fn open_signed(
    what: &'static str,
    roles: &[Role<'_>],
    domain: &[u8],
    bytes: &[u8],
) -> Result<Vec<u8>, Reject> {
    if let Some(empty) = roles.iter().find(|r| r.keys.is_empty()) {
        return Err(Reject::NoKeys(empty.name));
    }
    let env: Envelope = serde_json::from_slice(bytes).map_err(|e| malformed(what, e))?;
    let payload = b64(&env.payload).map_err(|e| malformed(what, e))?;
    let mut message = domain.to_vec();
    message.extend_from_slice(&payload);
    for role in roles {
        let valid = role
            .keys
            .iter()
            .filter(|k| {
                let id = role.scheme.key_id(k);
                env.signatures
                    .iter()
                    .any(|s| s.keyid == id && role.scheme.verifies(k, &message, &s.sig))
            })
            .map(Vec::as_slice)
            .collect::<BTreeSet<_>>()
            .len();
        // Never less than one, whatever a root built in code says.
        let required = role.threshold.max(1);
        if valid < required {
            return Err(match role.scheme {
                Scheme::MlDsa65 => Reject::TooFewMlDsaSignatures {
                    document: what,
                    valid,
                    required,
                },
                Scheme::SlhDsa => Reject::TooFewSlhDsaSignatures {
                    document: what,
                    valid,
                    required,
                },
            });
        }
    }
    Ok(payload)
}

/// [`open_signed`] for a document of the release keys: `root.targets_ml_dsa`
/// signed it to their threshold and `root.targets_slh_dsa` signed the same
/// bytes to theirs. Neither stands in for the other.
fn open_release(
    what: &'static str,
    domain: &[u8],
    root: &TrustRoot,
    bytes: &[u8],
) -> Result<Vec<u8>, Reject> {
    open_signed(what, &root.release_roles(), domain, bytes)
}

/// The next key set, from the root document `signed`: the trusted keys file
/// that replaces `current`, in the envelope, signed over the root domain.
///
/// It is taken only when it carries the number after `current`'s, when
/// `current`'s release keys signed it to `current`'s thresholds (ML-DSA-65
/// and SLH-DSA), and when the release keys it brings in signed it to its own
/// thresholds. So a holder of fewer keys than a threshold cannot add a key,
/// drop one or lower the threshold, an old root document cannot be played
/// again, and a key set that could not sign a release is never adopted.
///
/// Returns the new root and the payload: the bytes to keep as the trusted
/// keys file.
pub fn rotate(current: &TrustRoot, signed: &[u8]) -> Result<(TrustRoot, Vec<u8>), Reject> {
    let payload = open_release("root", ROOT_DOMAIN, current, signed)?;
    let next = TrustRoot::from_json(&payload)?;
    let expected = current.version.saturating_add(1);
    if next.version != expected {
        return Err(Reject::RootVersion {
            got: next.version,
            expected,
        });
    }
    open_release(
        "root (checked against the keys it brings in)",
        ROOT_DOMAIN,
        &next,
        signed,
    )?;
    Ok((next, payload))
}

/// Hex SHA-256 of a signed document's payload: the bytes its signers signed,
/// without the domain. It is what the release log records of a `targets` or
/// `libraries` document, and it does not change when a signature is added.
pub fn payload_sha256(file: &[u8]) -> Result<String, Reject> {
    let env: Envelope =
        serde_json::from_slice(file).map_err(|e| malformed("signed document", e))?;
    let payload = b64(&env.payload).map_err(|e| malformed("signed document", e))?;
    Ok(hex::encode(Sha256::digest(payload)))
}

/// A document of the update metadata, as the publisher's tools name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ReleaseDocument {
    Targets,
    Libraries,
    /// A change of the trusted keys (`<n>.root.json`).
    Root,
    /// Signed with ML-DSA-65 alone, by the timestamp role's key.
    Timestamp,
}

impl ReleaseDocument {
    fn name(self) -> &'static str {
        match self {
            Self::Targets => "targets",
            Self::Libraries => "libraries",
            Self::Root => "root",
            Self::Timestamp => "timestamp",
        }
    }

    fn domain(self) -> &'static [u8] {
        match self {
            Self::Targets => TARGETS_DOMAIN,
            Self::Libraries => LIBRARIES_DOMAIN,
            Self::Root => ROOT_DOMAIN,
            Self::Timestamp => TIMESTAMP_DOMAIN,
        }
    }
}

/// The publisher's side of the SLH-DSA signature every `targets`,
/// `libraries` and root document carries. `file` is the document's envelope,
/// with or without signatures. Returns it with `key`'s signature over
/// `domain || payload` added to its list, which is what [`open_release`]
/// asks for. The signature is checked before the document is returned.
///
/// Refused for a timestamp (ML-DSA-65 alone signs it), when the payload is
/// another kind of document, or when this key already signed it.
pub fn add_slh_dsa_signature(
    document: ReleaseDocument,
    file: &[u8],
    key: &SlhDsaSigningKey,
) -> Result<Vec<u8>, String> {
    if document == ReleaseDocument::Timestamp {
        return Err("a timestamp is signed with ML-DSA-65 alone".to_string());
    }
    let keyid = slh_dsa_key_id(key.verifying_key_bytes());
    add_signature(document, file, keyid, |message| {
        let sig = key
            .sign(context::UPDATE_METADATA, message)
            .map_err(|e| e.to_string())?;
        slh_dsa_verify(
            key.verifying_key_bytes(),
            context::UPDATE_METADATA,
            message,
            &sig,
        )
        .map_err(|e| format!("the signature just made does not verify: {e}"))?;
        Ok(sig)
    })
}

/// The publisher's side of the ML-DSA-65 signature, which every document
/// carries: [`add_slh_dsa_signature`]'s counterpart, for a timestamp too.
pub fn add_ml_dsa_signature(
    document: ReleaseDocument,
    file: &[u8],
    key: &MlDsaSigningKey,
) -> Result<Vec<u8>, String> {
    let keyid = ml_dsa_key_id(key.verifying_key_bytes());
    add_signature(document, file, keyid, |message| {
        let sig = key.sign(ML_DSA_CONTEXT, message);
        ml_dsa_verify(key.verifying_key_bytes(), ML_DSA_CONTEXT, message, &sig)
            .map_err(|e| format!("the signature just made does not verify: {e}"))?;
        Ok(sig)
    })
}

/// Adds one signature, made by `sign` over `domain || payload` and listed
/// under `keyid`, to the envelope of a `document`.
fn add_signature(
    document: ReleaseDocument,
    file: &[u8],
    keyid: String,
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<Vec<u8>, String> {
    #[derive(Deserialize)]
    struct Kind {
        #[serde(rename = "_type")]
        kind: String,
        spec: String,
    }
    let mut env: Envelope =
        serde_json::from_slice(file).map_err(|e| format!("not an update document: {e}"))?;
    let payload = b64(&env.payload).map_err(|e| format!("payload: {e}"))?;
    if document == ReleaseDocument::Root {
        // A root document's payload is a trusted keys file, which has no `_type`.
        TrustRoot::from_json(&payload).map_err(|e| e.to_string())?;
    } else {
        let kind: Kind = serde_json::from_slice(&payload).map_err(|e| format!("payload: {e}"))?;
        if kind.kind != document.name() {
            return Err(format!(
                "the document is `{}`, not `{}`",
                kind.kind,
                document.name()
            ));
        }
        if kind.spec != SPEC {
            return Err(format!(
                "the document is of the format `{}`, not `{SPEC}`",
                kind.spec
            ));
        }
    }
    if env.signatures.iter().any(|s| s.keyid == keyid) {
        return Err("the document already carries a signature by this key".to_string());
    }
    let mut message = document.domain().to_vec();
    message.extend_from_slice(&payload);
    let sig = sign(&message)?;
    env.signatures.push(Signature {
        keyid,
        sig: hex::encode(sig),
    });
    serde_json::to_vec(&env).map_err(|e| e.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timestamp {
    #[serde(rename = "_type")]
    pub kind: String,
    pub spec: String,
    /// Increases with every timestamp the channel signs.
    pub version: u64,
    pub issued_ms: u64,
    pub expires_ms: u64,
    /// The `version` of the targets document this timestamp vouches for.
    pub targets_version: u64,
    pub targets_length: u64,
    /// Hex SHA-256 of the targets envelope file, exactly as served.
    pub targets_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Class {
    /// Node-local fixes, performance, CLI/UI, non-consensus security.
    C0,
    /// New consensus or state rules, shipped dormant.
    C1,
    /// Cannot be dormant: halt-at-height.
    C2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    /// `<arch>-<os>`, e.g. `x86_64-linux`.
    pub platform: String,
    /// `tenzro` or `tenzro-node`: the file it replaces in the install directory.
    pub name: String,
    /// Path under the channel's base URL or directory.
    pub path: String,
    pub length: u64,
    /// Hex SHA-256.
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Targets {
    #[serde(rename = "_type")]
    pub kind: String,
    pub spec: String,
    /// Monotonic manifest number.
    pub version: u64,
    /// Release version, `major.minor.patch`.
    pub release: String,
    pub class: Class,
    /// One line.
    pub description: String,
    pub files: Vec<FileEntry>,
}

fn lower_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A path under the channel: relative, `/`-separated, no climbing.
fn platform_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 64
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn safe_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 256
        && !p.starts_with('/')
        && !p.contains(['\\', '\0'])
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

impl Targets {
    pub fn release_version(&self) -> Version {
        self.release
            .parse()
            .expect("checked when the targets were verified")
    }

    fn check_shape(&self) -> Result<(), Reject> {
        let bad = |why: &str| Err(malformed("targets", why));
        if self.kind != "targets" || self.spec != SPEC {
            return bad("wrong type or spec");
        }
        if self.version == 0 {
            return bad("version 0");
        }
        if let Err(e) = self.release.parse::<Version>() {
            return bad(&e);
        }
        if self.description.is_empty()
            || self.description.len() > 200
            || self.description.contains(['\n', '\r'])
        {
            return bad("description is not one short line");
        }
        if self.files.is_empty() || self.files.len() > 64 {
            return bad("file list empty or too long");
        }
        let mut seen = std::collections::HashSet::new();
        for f in &self.files {
            if !ALLOWED_NAMES.contains(&f.name.as_str()) {
                return bad("a file names something other than tenzro or tenzro-node");
            }
            if !platform_ok(&f.platform) {
                return bad("bad platform");
            }
            if !safe_path(&f.path) {
                return bad("a file path is not a plain relative path");
            }
            if f.length == 0 || f.length > MAX_FILE_BYTES || !lower_hex64(&f.sha256) {
                return bad("a file has no length or no valid SHA-256");
            }
            if !seen.insert((f.platform.clone(), f.name.clone())) {
                return bad("a platform lists the same file twice");
            }
        }
        Ok(())
    }

    /// The files for `platform`.
    pub fn files_for<'a>(&'a self, platform: &'a str) -> impl Iterator<Item = &'a FileEntry> {
        self.files.iter().filter(move |f| f.platform == platform)
    }
}

/// The files a release keeps beside its two binaries, per platform: the
/// libraries under `lib/`, the ones Windows loads from `bin/`, and the web
/// console `tenzro control --web` serves, under `share/console/` with its
/// scripts in `share/console/src/`. Signed by the
/// targets key under its own domain and published beside `targets.json`, which
/// stays binaries only; it holds for exactly the release and manifest number
/// of the targets document it is checked against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Libraries {
    #[serde(rename = "_type")]
    pub kind: String,
    pub spec: String,
    /// The `version` of the targets document it belongs to.
    pub version: u64,
    /// The `release` of the targets document it belongs to.
    pub release: String,
    /// Hex SHA-256 of the payload of the targets document it belongs to.
    pub targets_sha256: String,
    /// `name` is `<folder>/<file>`, the folder one of [`LIBRARY_FOLDERS`].
    pub files: Vec<FileEntry>,
    pub links: Vec<LibraryLink>,
}

/// A symbolic link among a platform's library files, as the archive has it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibraryLink {
    pub platform: String,
    /// `lib/<file>`.
    pub name: String,
    /// A file of the same platform and folder, `lib/<file>`.
    pub target: String,
}

/// The folders of a release directory whose files the libraries document
/// carries; each is taken whole from the new release by an update.
pub const LIBRARY_FOLDERS: [&str; 4] = ["lib", "bin", "share/console", "share/console/src"];

/// `<folder>/<file>`: one plain file name directly in one of
/// [`LIBRARY_FOLDERS`], never one of the two binaries in any case (Windows
/// and macOS file systems ignore case, so `bin/Tenzro-Node.exe` is the node).
fn library_name_ok(name: &str) -> bool {
    let Some((dir, file)) = name.rsplit_once('/') else {
        return false;
    };
    LIBRARY_FOLDERS.contains(&dir)
        && !file.is_empty()
        && file.len() <= 128
        && !file.starts_with('.')
        && file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
        && !(dir == "bin"
            && ALLOWED_NAMES.iter().any(|n| {
                file.eq_ignore_ascii_case(n) || file.eq_ignore_ascii_case(&format!("{n}.exe"))
            }))
}

impl Libraries {
    fn check_shape(&self) -> Result<(), Reject> {
        let bad = |why: &str| Err(malformed("libraries", why));
        if self.kind != "libraries" || self.spec != SPEC {
            return bad("wrong type or spec");
        }
        if self.release.parse::<Version>().is_err() || self.version == 0 {
            return bad("no release or manifest number");
        }
        if !lower_hex64(&self.targets_sha256) {
            return bad("no targets digest");
        }
        if self.files.len() + self.links.len() > MAX_LIBRARY_ENTRIES {
            return bad("too many entries");
        }
        // Names are told apart without regard to case, as the file systems that ignore it do.
        let mut seen = std::collections::HashSet::new();
        for f in &self.files {
            if !platform_ok(&f.platform) {
                return bad("bad platform");
            }
            if !library_name_ok(&f.name) {
                return bad("a library is not one file in lib/ or bin/");
            }
            if !safe_path(&f.path) {
                return bad("a file path is not a plain relative path");
            }
            if f.length == 0 || f.length > MAX_FILE_BYTES || !lower_hex64(&f.sha256) {
                return bad("a file has no length or no valid SHA-256");
            }
            if !seen.insert((f.platform.as_str(), f.name.to_ascii_lowercase())) {
                return bad("a platform lists the same library twice");
            }
        }
        for l in &self.links {
            if !platform_ok(&l.platform) || !l.name.starts_with("lib/") || !library_name_ok(&l.name)
            {
                return bad("a link is not one name in lib/");
            }
            if !self.files.iter().any(|f| {
                f.platform == l.platform && f.name == l.target && f.name.starts_with("lib/")
            }) {
                return bad("a link points at no library file of its platform");
            }
            if !seen.insert((l.platform.as_str(), l.name.to_ascii_lowercase())) {
                return bad("a platform lists the same library twice");
            }
        }
        Ok(())
    }

    /// The library files for `platform`.
    pub fn files_for<'a>(&'a self, platform: &'a str) -> impl Iterator<Item = &'a FileEntry> {
        self.files.iter().filter(move |f| f.platform == platform)
    }

    /// The links for `platform`.
    pub fn links_for<'a>(&'a self, platform: &'a str) -> impl Iterator<Item = &'a LibraryLink> {
        self.links.iter().filter(move |l| l.platform == platform)
    }
}

/// Checks a libraries document: signed by the trusted release keys, well formed,
/// and for exactly the targets document of `verified` (its payload digest,
/// release and manifest number), which was checked against the timestamp, so
/// the libraries are as fresh as it is.
pub fn verify_libraries(
    bytes: &[u8],
    root: &TrustRoot,
    verified: &Verified,
) -> Result<Libraries, Reject> {
    let targets = &verified.targets;
    let lib: Libraries =
        serde_json::from_slice(&open_release("libraries", LIBRARIES_DOMAIN, root, bytes)?)
            .map_err(|e| malformed("libraries", e))?;
    lib.check_shape()?;
    if lib.targets_sha256 != verified.targets_payload_sha256 {
        return Err(Reject::LibrariesMismatch("targets digest"));
    }
    if lib.release != targets.release {
        return Err(Reject::LibrariesMismatch("release"));
    }
    if lib.version != targets.version {
        return Err(Reject::LibrariesMismatch("manifest number"));
    }
    Ok(lib)
}

/// What this machine already knows.
#[derive(Debug, Clone)]
pub struct Local {
    /// Highest manifest number installed here; `0` if `tenzro update` never installed one.
    pub installed_manifest_version: u64,
    /// Highest timestamp number ever seen.
    pub highest_timestamp_version: u64,
    /// The release in the install directory (`install::installed_release`).
    pub installed_release: Version,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub timestamp_version: u64,
    pub targets: Targets,
    /// Hex SHA-256 of the targets payload, the exact bytes the targets key signed.
    pub targets_payload_sha256: String,
}

impl Verified {
    /// Whether this is an update to something newer than what runs here: a
    /// manifest number above the installed one and a release above the installed one.
    pub fn is_newer(&self, local: &Local) -> bool {
        self.targets.version > local.installed_manifest_version
            && self.targets.release_version() > local.installed_release
    }
}

/// Verifies `timestamp.json` and `targets.json` as served, at `now_ms`.
///
/// Fails closed on: an untrusted or missing signature, an expired or
/// replayed timestamp, a targets document that is not the one the timestamp
/// vouches for, a manifest number below the installed one, and a release
/// below the installed one. A manifest number equal to the installed one
/// verifies; [`Verified::is_newer`] says it is not an update.
pub fn verify(
    timestamp: &[u8],
    targets: &[u8],
    root: &TrustRoot,
    local: &Local,
    now_ms: u64,
) -> Result<Verified, Reject> {
    let ts_payload = open_signed(
        "timestamp",
        &[root.timestamp_role()],
        TIMESTAMP_DOMAIN,
        timestamp,
    )?;
    let ts: Timestamp =
        serde_json::from_slice(&ts_payload).map_err(|e| malformed("timestamp", e))?;
    if ts.kind != "timestamp" || ts.spec != SPEC || !lower_hex64(&ts.targets_sha256) {
        return Err(malformed("timestamp", "wrong type, spec or hash"));
    }
    if ts.expires_ms <= ts.issued_ms || ts.expires_ms - ts.issued_ms > MAX_TIMESTAMP_LIFETIME_MS {
        return Err(malformed("timestamp", "lifetime out of bounds"));
    }
    if ts.expires_ms <= now_ms {
        return Err(Reject::Expired {
            expired_ms: ts.expires_ms,
            now_ms,
        });
    }
    if ts.issued_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
        return Err(Reject::IssuedInFuture);
    }
    if ts.version < local.highest_timestamp_version {
        return Err(Reject::TimestampRollback {
            got: ts.version,
            seen: local.highest_timestamp_version,
        });
    }

    if targets.len() as u64 != ts.targets_length {
        return Err(Reject::TargetsMismatch("length"));
    }
    if hex::encode(Sha256::digest(targets)) != ts.targets_sha256 {
        return Err(Reject::TargetsMismatch("SHA-256"));
    }
    let payload = open_release("targets", TARGETS_DOMAIN, root, targets)?;
    let targets_payload_sha256 = hex::encode(Sha256::digest(&payload));
    let tg: Targets = serde_json::from_slice(&payload).map_err(|e| malformed("targets", e))?;
    tg.check_shape()?;
    if tg.version != ts.targets_version {
        return Err(Reject::TargetsMismatch("version"));
    }
    if tg.version < local.installed_manifest_version {
        return Err(Reject::ManifestRollback {
            got: tg.version,
            installed: local.installed_manifest_version,
        });
    }
    if tg.release_version() < local.installed_release {
        return Err(Reject::ReleaseRollback {
            release: tg.release.clone(),
            installed: local.installed_release.to_string(),
        });
    }
    Ok(Verified {
        timestamp_version: ts.version,
        targets: tg,
        targets_payload_sha256,
    })
}

#[cfg(test)]
pub(crate) mod fixture {
    //! Signs metadata the way a release tool would, for tests.
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, OnceLock};

    /// An SLH-DSA key takes a moment to make and a signature seconds, so a
    /// test binary makes each key once and each signature once.
    fn slh_dsa_key(seed: u8) -> Arc<SlhDsaSigningKey> {
        static KEYS: OnceLock<Mutex<HashMap<u8, Arc<SlhDsaSigningKey>>>> = OnceLock::new();
        KEYS.get_or_init(Default::default)
            .lock()
            .unwrap()
            .entry(seed)
            .or_insert_with(|| {
                Arc::new(SlhDsaSigningKey::from_seeds(
                    &[seed; 24],
                    &[seed ^ 0x55; 24],
                    &[seed ^ 0xaa; 24],
                ))
            })
            .clone()
    }

    fn slh_dsa_sign(seed: u8, message: &[u8]) -> Vec<u8> {
        type Made = Arc<OnceLock<Vec<u8>>>;
        static MADE: OnceLock<Mutex<HashMap<(u8, [u8; 32]), Made>>> = OnceLock::new();
        let cell = MADE
            .get_or_init(Default::default)
            .lock()
            .unwrap()
            .entry((seed, Sha256::digest(message).into()))
            .or_default()
            .clone();
        cell.get_or_init(|| {
            slh_dsa_key(seed)
                .sign(context::UPDATE_METADATA, message)
                .unwrap()
        })
        .clone()
    }

    /// A key holder's keys: the ML-DSA-65 key and the SLH-DSA key. As a
    /// release holder both sign every document; as the timestamp role the
    /// ML-DSA-65 key signs alone.
    pub struct Key {
        seed: u8,
        ml_dsa: MlDsaSigningKey,
        slh_dsa: Arc<SlhDsaSigningKey>,
    }

    impl Key {
        pub fn new(seed: u8) -> Self {
            let seed = seed.max(1);
            Self {
                seed,
                ml_dsa: MlDsaSigningKey::from_seed(&[seed; 32]).unwrap(),
                slh_dsa: slh_dsa_key(seed),
            }
        }
        pub fn ml_dsa(&self) -> Vec<u8> {
            self.ml_dsa.verifying_key_bytes().to_vec()
        }
        pub fn slh_dsa(&self) -> Vec<u8> {
            self.slh_dsa.verifying_key_bytes().to_vec()
        }
        pub fn ml_dsa_signing_key(&self) -> &MlDsaSigningKey {
            &self.ml_dsa
        }
        pub fn slh_dsa_signing_key(&self) -> &SlhDsaSigningKey {
            &self.slh_dsa
        }
        fn message(domain: &[u8], payload: &[u8]) -> Vec<u8> {
            let mut m = domain.to_vec();
            m.extend_from_slice(payload);
            m
        }
        fn ml_dsa_signature(&self, domain: &[u8], payload: &[u8]) -> Signature {
            Signature {
                keyid: ml_dsa_key_id(self.ml_dsa.verifying_key_bytes()),
                sig: hex::encode(
                    self.ml_dsa
                        .sign(ML_DSA_CONTEXT, &Self::message(domain, payload)),
                ),
            }
        }
        fn slh_dsa_signature(&self, domain: &[u8], payload: &[u8]) -> Signature {
            Signature {
                keyid: slh_dsa_key_id(self.slh_dsa.verifying_key_bytes()),
                sig: hex::encode(slh_dsa_sign(self.seed, &Self::message(domain, payload))),
            }
        }
        /// The document signed by the ML-DSA-65 key alone.
        pub fn ml_dsa_only(&self, document: ReleaseDocument, payload: &[u8]) -> Vec<u8> {
            envelope(
                payload,
                vec![self.ml_dsa_signature(document.domain(), payload)],
            )
        }
        /// The document signed by the SLH-DSA key alone.
        pub fn slh_dsa_only(&self, document: ReleaseDocument, payload: &[u8]) -> Vec<u8> {
            envelope(
                payload,
                vec![self.slh_dsa_signature(document.domain(), payload)],
            )
        }
        /// Both signatures over `domain || payload`, whatever the domain.
        pub fn sign_under(&self, domain: &[u8], payload: &[u8]) -> Vec<u8> {
            envelope(
                payload,
                vec![
                    self.ml_dsa_signature(domain, payload),
                    self.slh_dsa_signature(domain, payload),
                ],
            )
        }
        fn release(&self, document: ReleaseDocument, payload: &[u8]) -> Vec<u8> {
            self.sign_under(document.domain(), payload)
        }
        pub fn sign_targets(&self, t: &Targets) -> Vec<u8> {
            self.release(ReleaseDocument::Targets, &serde_json::to_vec(t).unwrap())
        }
        /// A timestamp carries the ML-DSA-65 signature alone.
        pub fn sign_timestamp(&self, t: &Timestamp) -> Vec<u8> {
            self.ml_dsa_only(ReleaseDocument::Timestamp, &serde_json::to_vec(t).unwrap())
        }
        pub fn sign_libraries(&self, l: &Libraries) -> Vec<u8> {
            self.release(ReleaseDocument::Libraries, &serde_json::to_vec(l).unwrap())
        }
        /// `file`, the next trusted keys file, as a root document signed by this key.
        pub fn sign_root(&self, file: &[u8]) -> Vec<u8> {
            self.release(ReleaseDocument::Root, file)
        }
    }

    /// The envelope of `payload` with `signatures`; with none, the document
    /// as the channel tool builds it before anybody signs.
    pub fn envelope(payload: &[u8], signatures: Vec<Signature>) -> Vec<u8> {
        serde_json::to_vec(&Envelope {
            payload: base64::engine::general_purpose::STANDARD.encode(payload),
            signatures,
        })
        .unwrap()
    }

    /// The document signed with ECDSA P-256 over SHA-256(domain || payload)
    /// and listed under the SHA-256 of the SEC1 key: a signature of a scheme
    /// the format does not have.
    pub fn p256_signed(document: ReleaseDocument, payload: &[u8]) -> Vec<u8> {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        let mut scalar = [0u8; 32];
        scalar[0] = 0x21;
        scalar[31] = 1;
        let key = p256::ecdsa::SigningKey::from_slice(&scalar).unwrap();
        let digest: [u8; 32] = Sha256::digest(Key::message(document.domain(), payload)).into();
        let sig: p256::ecdsa::Signature = key.sign_prehash(&digest).unwrap();
        let sec1 = key.verifying_key().to_sec1_point(false);
        envelope(
            payload,
            vec![Signature {
                keyid: hex::encode(Sha256::digest(sec1.as_bytes())),
                sig: hex::encode(sig.to_bytes()),
            }],
        )
    }

    /// `document` with the signatures of `others`, envelopes of the same
    /// payload, added to its own: what several key holders hand in.
    pub fn signed_also(document: &[u8], others: &[&[u8]]) -> Vec<u8> {
        let mut env: Envelope = serde_json::from_slice(document).unwrap();
        for other in others {
            let other: Envelope = serde_json::from_slice(other).unwrap();
            assert_eq!(other.payload, env.payload);
            env.signatures.extend(other.signatures);
        }
        serde_json::to_vec(&env).unwrap()
    }

    /// A trusted keys file as its bytes: every release holder lists both
    /// keys, and both roles of the release keys take the same threshold.
    pub fn keys_file(
        version: u64,
        targets: &[&Key],
        targets_threshold: usize,
        timestamp: &Key,
    ) -> Vec<u8> {
        serde_json::json!({
            "version": version,
            "targets_ml_dsa": targets.iter().map(|k| hex::encode(k.ml_dsa())).collect::<Vec<_>>(),
            "targets_ml_dsa_threshold": targets_threshold,
            "targets_slh_dsa": targets.iter().map(|k| hex::encode(k.slh_dsa())).collect::<Vec<_>>(),
            "targets_slh_dsa_threshold": targets_threshold,
            "timestamp_ml_dsa": [hex::encode(timestamp.ml_dsa())],
        })
        .to_string()
        .into_bytes()
    }

    pub const NOW: u64 = 1_900_000_000_000;

    pub fn root(targets: &Key, timestamp: &Key) -> TrustRoot {
        TrustRoot {
            version: 1,
            targets_ml_dsa: vec![targets.ml_dsa()],
            targets_ml_dsa_threshold: 1,
            targets_slh_dsa: vec![targets.slh_dsa()],
            targets_slh_dsa_threshold: 1,
            timestamp_ml_dsa: vec![timestamp.ml_dsa()],
            timestamp_ml_dsa_threshold: 1,
            release_log: None,
        }
    }

    pub fn targets(version: u64, release: &str, files: Vec<FileEntry>) -> Targets {
        Targets {
            kind: "targets".into(),
            spec: SPEC.into(),
            version,
            release: release.into(),
            class: Class::C0,
            description: "Fixes a checkpoint submission stall".into(),
            files,
        }
    }

    pub fn file(name: &str, content: &[u8]) -> FileEntry {
        FileEntry {
            platform: "x86_64-linux".into(),
            name: name.into(),
            path: format!("files/{name}"),
            length: content.len() as u64,
            sha256: hex::encode(Sha256::digest(content)),
        }
    }

    /// A timestamp vouching for `targets_file` as served.
    pub fn timestamp_for(
        targets: &Targets,
        targets_file: &[u8],
        version: u64,
        issued_ms: u64,
        lifetime_ms: u64,
    ) -> Timestamp {
        Timestamp {
            kind: "timestamp".into(),
            spec: SPEC.into(),
            version,
            issued_ms,
            expires_ms: issued_ms + lifetime_ms,
            targets_version: targets.version,
            targets_length: targets_file.len() as u64,
            targets_sha256: hex::encode(Sha256::digest(targets_file)),
        }
    }

    pub fn good_targets() -> Targets {
        targets(
            4,
            "0.2.2",
            vec![file("tenzro", b"new cli"), file("tenzro-node", b"new node")],
        )
    }

    pub fn library(platform: &str, name: &str, content: &[u8]) -> FileEntry {
        FileEntry {
            platform: platform.into(),
            name: name.into(),
            path: format!("0.2.2/{platform}/{name}"),
            ..file("tenzro", content)
        }
    }

    pub fn verified_targets() -> Verified {
        Verified {
            timestamp_version: 11,
            targets: good_targets(),
            targets_payload_sha256: hex::encode(Sha256::digest(
                serde_json::to_vec(&good_targets()).unwrap(),
            )),
        }
    }

    pub fn good_libraries() -> Libraries {
        Libraries {
            kind: "libraries".into(),
            spec: SPEC.into(),
            version: 4,
            release: "0.2.2".into(),
            targets_sha256: verified_targets().targets_payload_sha256,
            files: vec![
                library("x86_64-linux-cuda", "lib/libonnxruntime.so.1.22.0", b"ort"),
                library("x86_64-windows-cuda", "bin/onnxruntime.dll", b"ort dll"),
            ],
            links: vec![LibraryLink {
                platform: "x86_64-linux-cuda".into(),
                name: "lib/libonnxruntime.so.1".into(),
                target: "lib/libonnxruntime.so.1.22.0".into(),
            }],
        }
    }

    pub fn local() -> Local {
        Local {
            installed_manifest_version: 3,
            highest_timestamp_version: 10,
            installed_release: "0.2.1".parse().unwrap(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fixture::*;
    use super::*;

    const HOUR: u64 = 3_600_000;

    struct Served {
        timestamp: Vec<u8>,
        targets: Vec<u8>,
    }

    fn serve(
        tk: &Key,
        sk: &Key,
        t: &Targets,
        ts_version: u64,
        issued: u64,
        lifetime: u64,
    ) -> Served {
        let targets = tk.sign_targets(t);
        let ts = timestamp_for(t, &targets, ts_version, issued, lifetime);
        Served {
            timestamp: sk.sign_timestamp(&ts),
            targets,
        }
    }

    #[test]
    fn the_console_and_its_scripts_are_library_folders() {
        for name in [
            "share/console/index.html",
            "share/console/manifest.webmanifest",
            "share/console/src/app.js",
            "lib/libonnxruntime.so.1",
            "bin/onnxruntime.dll",
        ] {
            assert!(library_name_ok(name), "{name}");
        }
    }

    #[test]
    fn a_libraries_document_of_the_verified_targets_is_accepted() {
        let tk = Key::new(1);
        let root = root(&tk, &Key::new(2));
        let l = verify_libraries(
            &tk.sign_libraries(&good_libraries()),
            &root,
            &verified_targets(),
        )
        .unwrap();
        assert_eq!(l.files_for("x86_64-linux-cuda").count(), 1);
        assert_eq!(l.links_for("x86_64-linux-cuda").count(), 1);
        assert_eq!(l.files_for("x86_64-linux").count(), 0);
    }

    #[test]
    fn a_libraries_document_of_another_release_key_or_shape_is_refused() {
        let tk = Key::new(1);
        let root = root(&tk, &Key::new(2));
        let refused = |l: &Libraries, key: &Key| {
            verify_libraries(&key.sign_libraries(l), &root, &verified_targets()).unwrap_err()
        };
        let mut other = good_libraries();
        other.release = "0.2.9".into();
        assert!(matches!(
            refused(&other, &tk),
            Reject::LibrariesMismatch("release")
        ));
        let mut other = good_libraries();
        other.targets_sha256 = "0".repeat(64);
        assert!(matches!(
            refused(&other, &tk),
            Reject::LibrariesMismatch("targets digest")
        ));
        let mut other = good_libraries();
        other.version = 5;
        assert!(matches!(
            refused(&other, &tk),
            Reject::LibrariesMismatch("manifest number")
        ));
        // The timestamp key, or any key not trusted for targets, signs no libraries.
        assert!(matches!(
            refused(&good_libraries(), &Key::new(2)),
            Reject::TooFewMlDsaSignatures { .. }
        ));
        // A targets envelope is not a libraries document: the domains differ.
        assert!(matches!(
            verify_libraries(
                &tk.sign_targets(&good_targets()),
                &root,
                &verified_targets()
            )
            .unwrap_err(),
            Reject::TooFewMlDsaSignatures { .. }
        ));
        for name in [
            "lib/../x",
            "lib/.hidden",
            "etc/libx.so",
            "lib/a/b.so",
            "lib/",
            "share/network/13380.toml",
            "share/console/src/deep/x.js",
            "share/x.js",
            "share/console/.hidden",
            "bin/tenzro-node.exe",
            "bin/Tenzro-Node.exe",
            "bin/TENZRO.EXE",
            "bin/tenzro",
            "libx.so",
        ] {
            let mut bad = good_libraries();
            bad.files[0].name = name.into();
            bad.links.clear();
            assert!(
                matches!(refused(&bad, &tk), Reject::Malformed("libraries", _)),
                "{name}"
            );
        }
        let mut dangling = good_libraries();
        dangling.links[0].target = "lib/libmissing.so".into();
        assert!(matches!(
            refused(&dangling, &tk),
            Reject::Malformed("libraries", _)
        ));
        let mut cross = good_libraries();
        cross.links[0].platform = "x86_64-windows-cuda".into();
        assert!(matches!(
            refused(&cross, &tk),
            Reject::Malformed("libraries", _)
        ));
        let mut cased = good_libraries();
        cased.files.push(library(
            "x86_64-linux-cuda",
            "lib/LIBONNXRUNTIME.so.1.22.0",
            b"same file on a case-blind file system",
        ));
        assert!(matches!(
            refused(&cased, &tk),
            Reject::Malformed("libraries", _)
        ));
        let mut twice = good_libraries();
        twice.links[0].name = "lib/libonnxruntime.so.1.22.0".into();
        twice.links[0].target = "lib/libonnxruntime.so.1.22.0".into();
        assert!(matches!(
            refused(&twice, &tk),
            Reject::Malformed("libraries", _)
        ));
    }

    #[test]
    fn a_validly_signed_newer_manifest_is_accepted() {
        let (tk, sk) = (Key::new(1), Key::new(2));
        let s = serve(&tk, &sk, &good_targets(), 11, NOW - HOUR, 24 * HOUR);
        let v = verify(&s.timestamp, &s.targets, &root(&tk, &sk), &local(), NOW).unwrap();
        assert_eq!(v.targets.release, "0.2.2");
        assert_eq!(v.timestamp_version, 11);
        assert!(v.is_newer(&local()));
    }

    #[test]
    fn a_tampered_file_list_is_rejected() {
        let (tk, sk) = (Key::new(1), Key::new(2));
        let s = serve(&tk, &sk, &good_targets(), 11, NOW - HOUR, 24 * HOUR);
        // An attacker swaps a hash inside the payload but keeps the signature.
        let mut env: Envelope = serde_json::from_slice(&s.targets).unwrap();
        let mut t: Targets = serde_json::from_slice(&b64(&env.payload).unwrap()).unwrap();
        t.files[0].sha256 = "0".repeat(64);
        env.payload =
            base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&t).unwrap());
        let tampered = serde_json::to_vec(&env).unwrap();
        // Even with a timestamp that vouches for the tampered bytes, the targets signature fails.
        let ts = timestamp_for(&t, &tampered, 11, NOW - HOUR, 24 * HOUR);
        let e = verify(
            &sk.sign_timestamp(&ts),
            &tampered,
            &root(&tk, &sk),
            &local(),
            NOW,
        )
        .unwrap_err();
        assert!(
            matches!(
                e,
                Reject::TooFewMlDsaSignatures {
                    document: "targets",
                    ..
                }
            ),
            "{e}"
        );
        // And against the genuine timestamp the swapped bytes are not the vouched-for file.
        let e = verify(&s.timestamp, &tampered, &root(&tk, &sk), &local(), NOW).unwrap_err();
        assert!(matches!(e, Reject::TargetsMismatch(_)), "{e}");
    }

    #[test]
    fn a_manifest_signed_by_an_untrusted_key_is_rejected() {
        let (tk, sk, evil) = (Key::new(1), Key::new(2), Key::new(9));
        let s = serve(&evil, &sk, &good_targets(), 11, NOW - HOUR, 24 * HOUR);
        let e = verify(&s.timestamp, &s.targets, &root(&tk, &sk), &local(), NOW).unwrap_err();
        assert!(
            matches!(
                e,
                Reject::TooFewMlDsaSignatures {
                    document: "targets",
                    ..
                }
            ),
            "{e}"
        );
        // The targets key cannot stand in for the timestamp key (role separation).
        let s = serve(&tk, &tk, &good_targets(), 11, NOW - HOUR, 24 * HOUR);
        let e = verify(&s.timestamp, &s.targets, &root(&tk, &sk), &local(), NOW).unwrap_err();
        assert!(
            matches!(
                e,
                Reject::TooFewMlDsaSignatures {
                    document: "timestamp",
                    ..
                }
            ),
            "{e}"
        );
    }

    #[test]
    fn a_manifest_number_below_the_installed_one_is_rejected_as_a_rollback() {
        let (tk, sk) = (Key::new(1), Key::new(2));
        let s = serve(
            &tk,
            &sk,
            &targets(2, "0.2.2", vec![file("tenzro", b"x")]),
            11,
            NOW - HOUR,
            24 * HOUR,
        );
        let e = verify(&s.timestamp, &s.targets, &root(&tk, &sk), &local(), NOW).unwrap_err();
        assert!(
            matches!(
                e,
                Reject::ManifestRollback {
                    got: 2,
                    installed: 3
                }
            ),
            "{e}"
        );
    }

    #[test]
    fn a_manifest_number_equal_to_the_installed_one_is_no_update() {
        let (tk, sk) = (Key::new(1), Key::new(2));
        let s = serve(
            &tk,
            &sk,
            &targets(3, "0.2.2", vec![file("tenzro", b"x")]),
            11,
            NOW - HOUR,
            24 * HOUR,
        );
        let v = verify(&s.timestamp, &s.targets, &root(&tk, &sk), &local(), NOW).unwrap();
        assert!(!v.is_newer(&local()));
    }

    #[test]
    fn a_release_older_than_the_installed_one_is_rejected_whatever_its_number() {
        let (tk, sk) = (Key::new(1), Key::new(2));
        let s = serve(
            &tk,
            &sk,
            &targets(9, "0.2.0", vec![file("tenzro", b"x")]),
            11,
            NOW - HOUR,
            24 * HOUR,
        );
        let e = verify(&s.timestamp, &s.targets, &root(&tk, &sk), &local(), NOW).unwrap_err();
        assert!(matches!(e, Reject::ReleaseRollback { .. }), "{e}");
    }

    #[test]
    fn an_expired_timestamp_is_rejected_as_a_freeze() {
        let (tk, sk) = (Key::new(1), Key::new(2));
        let s = serve(&tk, &sk, &good_targets(), 11, NOW - 48 * HOUR, 24 * HOUR);
        let e = verify(&s.timestamp, &s.targets, &root(&tk, &sk), &local(), NOW).unwrap_err();
        assert!(matches!(e, Reject::Expired { .. }), "{e}");
    }

    #[test]
    fn a_replayed_older_timestamp_is_rejected() {
        let (tk, sk) = (Key::new(1), Key::new(2));
        let s = serve(&tk, &sk, &good_targets(), 9, NOW - HOUR, 24 * HOUR);
        let e = verify(&s.timestamp, &s.targets, &root(&tk, &sk), &local(), NOW).unwrap_err();
        assert!(
            matches!(e, Reject::TimestampRollback { got: 9, seen: 10 }),
            "{e}"
        );
    }

    #[test]
    fn a_timestamp_from_the_future_is_rejected() {
        let (tk, sk) = (Key::new(1), Key::new(2));
        let s = serve(&tk, &sk, &good_targets(), 11, NOW + HOUR, 24 * HOUR);
        let e = verify(&s.timestamp, &s.targets, &root(&tk, &sk), &local(), NOW).unwrap_err();
        assert!(matches!(e, Reject::IssuedInFuture), "{e}");
    }

    #[test]
    fn a_targets_file_the_timestamp_does_not_vouch_for_is_rejected() {
        let (tk, sk) = (Key::new(1), Key::new(2));
        let s = serve(&tk, &sk, &good_targets(), 11, NOW - HOUR, 24 * HOUR);
        // A genuinely signed but different (older) targets document.
        let other = tk.sign_targets(&targets(3, "0.2.1", vec![file("tenzro", b"old")]));
        let e = verify(&s.timestamp, &other, &root(&tk, &sk), &local(), NOW).unwrap_err();
        assert!(matches!(e, Reject::TargetsMismatch(_)), "{e}");
    }

    #[test]
    fn a_root_with_no_timestamp_key_fails_closed() {
        let tk = Key::new(1);
        let s = serve(&tk, &tk, &good_targets(), 11, NOW - HOUR, 24 * HOUR);
        let e = verify(
            &s.timestamp,
            &s.targets,
            &TrustRoot::embedded(),
            &local(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(e, Reject::NoKeys("timestamp_ml_dsa")), "{e}");
    }

    #[test]
    fn hostile_file_entries_are_rejected() {
        let (tk, sk) = (Key::new(1), Key::new(2));
        for mutate in [
            (|f: &mut FileEntry| f.path = "../../etc/passwd".into()) as fn(&mut FileEntry),
            |f| f.path = "/abs".into(),
            |f| f.name = "sh".into(),
            |f| f.sha256 = "ABC".into(),
            |f| f.length = 0,
        ] {
            let mut t = good_targets();
            mutate(&mut t.files[0]);
            let s = serve(&tk, &sk, &t, 11, NOW - HOUR, 24 * HOUR);
            let e = verify(&s.timestamp, &s.targets, &root(&tk, &sk), &local(), NOW).unwrap_err();
            assert!(matches!(e, Reject::Malformed("targets", _)), "{e}");
        }
    }

    #[test]
    fn the_built_in_root_lists_no_key_and_versions_compare_numerically() {
        let e = TrustRoot::embedded();
        assert!(
            e.targets_ml_dsa.is_empty()
                && e.targets_slh_dsa.is_empty()
                && e.timestamp_ml_dsa.is_empty()
                && e.release_log.is_none()
        );
        // So a machine without a trusted keys file takes no release, however it is signed.
        let (tk, sk) = (Key::new(1), Key::new(2));
        let s = serve(&tk, &sk, &good_targets(), 11, NOW - HOUR, 24 * HOUR);
        assert!(verify(&s.timestamp, &s.targets, &e, &local(), NOW).is_err());
        assert!(matches!(
            verify_libraries(&tk.sign_libraries(&good_libraries()), &e, &verified_targets()),
            Err(Reject::NoKeys("targets_ml_dsa"))
        ));
        assert!("0.10.0".parse::<Version>().unwrap() > "0.9.9".parse().unwrap());
        assert!("0.2".parse::<Version>().is_err() && "0.2.1-rc1".parse::<Version>().is_err());
        let v: Version = "0.2.1".parse().unwrap();
        assert_eq!(v.releases_behind(&"0.2.1".parse().unwrap()), 0);
        assert_eq!(v.releases_behind(&"0.2.2".parse().unwrap()), 1);
        assert_eq!(v.releases_behind(&"0.2.4".parse().unwrap()), 3);
        assert_eq!(v.releases_behind(&"0.3.0".parse().unwrap()), 2);
    }

    #[test]
    fn a_trusted_keys_file_lists_ml_dsa_and_slh_dsa_keys_and_nothing_else() {
        let (tk, sk) = (Key::new(1), Key::new(2));
        let (ml, slh, ts) = (
            hex::encode(tk.ml_dsa()),
            hex::encode(tk.slh_dsa()),
            hex::encode(sk.ml_dsa()),
        );
        let parse = |json: serde_json::Value| TrustRoot::from_json(json.to_string().as_bytes());
        let r = parse(serde_json::json!({
            "targets_ml_dsa": [ml], "targets_slh_dsa": [slh], "timestamp_ml_dsa": [ts],
        }))
        .unwrap();
        assert_eq!(r, root(&tk, &sk));
        assert_eq!(
            (
                r.version,
                r.targets_ml_dsa_threshold,
                r.targets_slh_dsa_threshold,
                r.timestamp_ml_dsa_threshold
            ),
            (1, 1, 1, 1)
        );
        let s = serve(&tk, &sk, &good_targets(), 11, NOW - HOUR, 24 * HOUR);
        verify(&s.timestamp, &s.targets, &r, &local(), NOW).unwrap();

        // A key of the wrong scheme or length is no key of the role.
        assert!(parse(serde_json::json!({ "targets_ml_dsa": [slh] })).is_err());
        assert!(parse(serde_json::json!({ "targets_slh_dsa": [ml] })).is_err());
        assert!(parse(serde_json::json!({ "timestamp_ml_dsa": [slh] })).is_err());
        assert!(parse(serde_json::json!({ "targets_slh_dsa": ["5a5a"] })).is_err());
        // A P-256 point is no key here, and the format has no field for one.
        let p256_point = hex::encode([4u8; 65]);
        assert!(parse(serde_json::json!({ "targets_ml_dsa": [p256_point] })).is_err());
        assert!(
            parse(serde_json::json!({
                "targets": [p256_point], "targets_ml_dsa": [ml], "targets_slh_dsa": [slh],
                "timestamp_ml_dsa": [ts],
            }))
            .is_err()
        );
        assert!(
            parse(serde_json::json!({
                "targets_ml_dsa": [ml], "targets_slh_dsa": [slh], "timestamp": [p256_point],
            }))
            .is_err()
        );
        // Both signatures are always asked for: there is no switch for the second.
        assert!(
            parse(serde_json::json!({
                "targets_ml_dsa": [ml], "targets_slh_dsa": [slh], "timestamp_ml_dsa": [ts],
                "targets_slh_dsa_required": false,
            }))
            .is_err()
        );
        assert_ne!(
            slh_dsa_key_id(&[0x5a; SLH_DSA_PK_LEN]),
            ml_dsa_key_id(&[0x5a; SLH_DSA_PK_LEN])
        );

        // A file that leaves out a role's keys parses and refuses every release.
        let check = |r: &TrustRoot| verify(&s.timestamp, &s.targets, r, &local(), NOW);
        let no_slh = parse(serde_json::json!({ "targets_ml_dsa": [ml], "timestamp_ml_dsa": [ts] }))
            .unwrap();
        assert!(matches!(
            check(&no_slh),
            Err(Reject::NoKeys("targets_slh_dsa"))
        ));
        let no_ml = parse(serde_json::json!({ "targets_slh_dsa": [slh], "timestamp_ml_dsa": [ts] }))
            .unwrap();
        assert!(matches!(
            check(&no_ml),
            Err(Reject::NoKeys("targets_ml_dsa"))
        ));
        let no_ts = parse(serde_json::json!({ "targets_ml_dsa": [ml], "targets_slh_dsa": [slh] }))
            .unwrap();
        assert!(matches!(
            check(&no_ts),
            Err(Reject::NoKeys("timestamp_ml_dsa"))
        ));
        assert!(check(&parse(serde_json::json!({})).unwrap()).is_err());
    }

    /// A timestamp by `sk` for `targets_file` as served.
    fn stamped(sk: &Key, t: &Targets, targets_file: Vec<u8>) -> Served {
        let ts = timestamp_for(t, &targets_file, 11, NOW - HOUR, 24 * HOUR);
        Served {
            timestamp: sk.sign_timestamp(&ts),
            targets: targets_file,
        }
    }

    /// The rule of the format: a release document takes ML-DSA-65 and
    /// SLH-DSA, a timestamp ML-DSA-65 alone, and nothing else counts.
    #[test]
    fn a_release_document_takes_ml_dsa_and_slh_dsa_and_a_timestamp_ml_dsa_alone() {
        let (tk, sk) = (Key::new(1), Key::new(2));
        let r = root(&tk, &sk);
        let t = good_targets();
        let payload = serde_json::to_vec(&t).unwrap();
        let check = |s: &Served, r: &TrustRoot| verify(&s.timestamp, &s.targets, r, &local(), NOW);

        // Both signatures on the targets, one on the timestamp: accepted.
        let both = tk.sign_targets(&t);
        let good = stamped(&sk, &t, both.clone());
        let env: Envelope = serde_json::from_slice(&good.timestamp).unwrap();
        assert_eq!(env.signatures.len(), 1);
        assert_eq!(env.signatures[0].keyid, ml_dsa_key_id(&sk.ml_dsa()));
        assert_eq!(check(&good, &r).unwrap().targets, t);

        // ML-DSA-65 without SLH-DSA.
        let ml_dsa_only = stamped(&sk, &t, tk.ml_dsa_only(ReleaseDocument::Targets, &payload));
        let e = check(&ml_dsa_only, &r).unwrap_err();
        assert!(
            matches!(
                e,
                Reject::TooFewSlhDsaSignatures {
                    document: "targets",
                    valid: 0,
                    required: 1
                }
            ),
            "{e}"
        );
        let said = e.to_string();
        assert!(
            said.contains("the targets carries 0 valid SLH-DSA") && said.contains("asks for 1"),
            "{said}"
        );

        // SLH-DSA without ML-DSA-65.
        let slh_dsa_only = stamped(&sk, &t, tk.slh_dsa_only(ReleaseDocument::Targets, &payload));
        assert!(matches!(
            check(&slh_dsa_only, &r),
            Err(Reject::TooFewMlDsaSignatures {
                document: "targets",
                valid: 0,
                required: 1
            })
        ));

        // A P-256 signature authorises nothing, alone or beside one of the two.
        let p256 = p256_signed(ReleaseDocument::Targets, &payload);
        assert!(matches!(
            check(&stamped(&sk, &t, p256.clone()), &r),
            Err(Reject::TooFewMlDsaSignatures { valid: 0, .. })
        ));
        let p256_and_ml_dsa = signed_also(&p256, &[&ml_dsa_only.targets]);
        assert!(matches!(
            check(&stamped(&sk, &t, p256_and_ml_dsa), &r),
            Err(Reject::TooFewSlhDsaSignatures { valid: 0, .. })
        ));
        let p256_and_slh_dsa = signed_also(&p256, &[&slh_dsa_only.targets]);
        assert!(matches!(
            check(&stamped(&sk, &t, p256_and_slh_dsa), &r),
            Err(Reject::TooFewMlDsaSignatures { valid: 0, .. })
        ));
        // Nor does one on the timestamp.
        let ts = timestamp_for(&t, &both, 11, NOW - HOUR, 24 * HOUR);
        let p256_stamp = Served {
            timestamp: p256_signed(
                ReleaseDocument::Timestamp,
                &serde_json::to_vec(&ts).unwrap(),
            ),
            targets: both.clone(),
        };
        assert!(matches!(
            check(&p256_stamp, &r),
            Err(Reject::TooFewMlDsaSignatures {
                document: "timestamp",
                valid: 0,
                ..
            })
        ));
        // An SLH-DSA signature on a timestamp is not what its role asks for.
        let slh_stamp = Served {
            timestamp: sk.slh_dsa_only(
                ReleaseDocument::Timestamp,
                &serde_json::to_vec(&ts).unwrap(),
            ),
            targets: both.clone(),
        };
        assert!(matches!(
            check(&slh_stamp, &r),
            Err(Reject::TooFewMlDsaSignatures {
                document: "timestamp",
                ..
            })
        ));

        // A changed SLH-DSA signature, and one by a key the root does not list, do not count.
        let mut env: Envelope = serde_json::from_slice(&both).unwrap();
        let last = env.signatures.last_mut().unwrap();
        assert_eq!(last.keyid, slh_dsa_key_id(&tk.slh_dsa()));
        let flipped = if last.sig.starts_with('0') { "1" } else { "0" };
        last.sig.replace_range(..1, flipped);
        let changed = stamped(&sk, &t, serde_json::to_vec(&env).unwrap());
        assert!(matches!(
            check(&changed, &r),
            Err(Reject::TooFewSlhDsaSignatures {
                document: "targets",
                ..
            })
        ));
        let other_root = TrustRoot {
            targets_slh_dsa: vec![vec![7; SLH_DSA_PK_LEN]],
            ..r.clone()
        };
        assert!(matches!(
            check(&good, &other_root),
            Err(Reject::TooFewSlhDsaSignatures {
                document: "targets",
                ..
            })
        ));

        // A key set that lacks either kind of release key takes nothing.
        let no_ml_dsa = TrustRoot {
            targets_ml_dsa: Vec::new(),
            ..r.clone()
        };
        assert!(matches!(
            check(&good, &no_ml_dsa),
            Err(Reject::NoKeys("targets_ml_dsa"))
        ));
        let no_slh_dsa = TrustRoot {
            targets_slh_dsa: Vec::new(),
            ..r.clone()
        };
        assert!(matches!(
            check(&good, &no_slh_dsa),
            Err(Reject::NoKeys("targets_slh_dsa"))
        ));

        // The libraries document is the release keys' too, and its domain is
        // its own: a signature made over `targets` bytes does not count.
        let l = good_libraries();
        let l_payload = serde_json::to_vec(&l).unwrap();
        let v = verified_targets();
        verify_libraries(&tk.sign_libraries(&l), &r, &v).unwrap();
        let l_ml_dsa_only = tk.ml_dsa_only(ReleaseDocument::Libraries, &l_payload);
        assert!(matches!(
            verify_libraries(&l_ml_dsa_only, &r, &v),
            Err(Reject::TooFewSlhDsaSignatures {
                document: "libraries",
                ..
            })
        ));
        let mut env: Envelope = serde_json::from_slice(&l_ml_dsa_only).unwrap();
        let targets_env: Envelope = serde_json::from_slice(&both).unwrap();
        env.signatures.extend(targets_env.signatures);
        assert!(matches!(
            verify_libraries(&serde_json::to_vec(&env).unwrap(), &r, &v),
            Err(Reject::TooFewSlhDsaSignatures {
                document: "libraries",
                ..
            })
        ));
        assert!(matches!(
            verify_libraries(&tk.slh_dsa_only(ReleaseDocument::Libraries, &l_payload), &r, &v),
            Err(Reject::TooFewMlDsaSignatures {
                document: "libraries",
                ..
            })
        ));
    }

    /// The format number is part of what is signed and of the payload.
    #[test]
    fn a_document_of_an_earlier_format_is_refused() {
        let (tk, sk) = (Key::new(1), Key::new(2));
        let r = root(&tk, &sk);
        let check = |timestamp: &[u8], targets: &[u8]| verify(timestamp, targets, &r, &local(), NOW);
        let t = good_targets();

        // `tenzro-update/2` documents, signed by the trusted keys over their own domains.
        let mut old = t.clone();
        old.spec = "tenzro-update/2".into();
        let old_file = tk.sign_under(
            b"tenzro-update/2\ntargets\n",
            &serde_json::to_vec(&old).unwrap(),
        );
        let mut old_ts = timestamp_for(&old, &old_file, 11, NOW - HOUR, 24 * HOUR);
        old_ts.spec = "tenzro-update/2".into();
        let old_stamp = sk.sign_under(
            b"tenzro-update/2\ntimestamp\n",
            &serde_json::to_vec(&old_ts).unwrap(),
        );
        assert!(matches!(
            check(&old_stamp, &old_file),
            Err(Reject::TooFewMlDsaSignatures {
                document: "timestamp",
                valid: 0,
                ..
            })
        ));
        // Under a current timestamp the old targets document still fails its own check.
        let ts = timestamp_for(&old, &old_file, 11, NOW - HOUR, 24 * HOUR);
        assert!(matches!(
            check(&sk.sign_timestamp(&ts), &old_file),
            Err(Reject::TooFewMlDsaSignatures {
                document: "targets",
                valid: 0,
                ..
            })
        ));
        // And a payload that says the old format is refused even when signed over the current domain.
        let relabelled = tk.sign_targets(&old);
        let ts = timestamp_for(&old, &relabelled, 11, NOW - HOUR, 24 * HOUR);
        assert!(matches!(
            check(&sk.sign_timestamp(&ts), &relabelled),
            Err(Reject::Malformed("targets", _))
        ));
        assert!(matches!(
            check(&sk.sign_timestamp(&old_ts), &old_file),
            Err(Reject::Malformed("timestamp", _))
        ));
    }

    #[test]
    fn a_threshold_of_two_takes_two_distinct_keys_of_the_role() {
        let (k1, k2, k3, sk, evil) = (
            Key::new(1),
            Key::new(3),
            Key::new(4),
            Key::new(2),
            Key::new(9),
        );
        let two_of_three = TrustRoot::from_json(&keys_file(1, &[&k1, &k2, &k3], 2, &sk)).unwrap();
        assert_eq!(
            (
                two_of_three.targets_ml_dsa_threshold,
                two_of_three.targets_slh_dsa_threshold
            ),
            (2, 2)
        );
        let t = good_targets();
        let payload = serde_json::to_vec(&t).unwrap();
        let check_under = |targets_file: Vec<u8>, root: &TrustRoot| {
            let ts = timestamp_for(&t, &targets_file, 11, NOW - HOUR, 24 * HOUR);
            verify(&sk.sign_timestamp(&ts), &targets_file, root, &local(), NOW)
        };
        let check = |targets_file: Vec<u8>| check_under(targets_file, &two_of_three);

        // One holder, however good, is one signature: the error says what was found and what is asked.
        let e = check(k1.sign_targets(&t)).unwrap_err();
        assert!(
            matches!(
                e,
                Reject::TooFewMlDsaSignatures {
                    document: "targets",
                    valid: 1,
                    required: 2
                }
            ),
            "{e}"
        );
        let said = e.to_string();
        assert!(
            said.contains("1 valid ML-DSA-65") && said.contains("asks for 2"),
            "{said}"
        );
        // The same key signing twice is still one signer.
        let twice = signed_also(&k1.sign_targets(&t), &[&k1.sign_targets(&t)]);
        assert!(matches!(
            check(twice),
            Err(Reject::TooFewMlDsaSignatures {
                valid: 1,
                required: 2,
                ..
            })
        ));
        // A key the role does not list adds nothing, and neither does the timestamp key.
        let with_stranger = signed_also(
            &k1.sign_targets(&t),
            &[&evil.sign_targets(&t), &sk.sign_targets(&t)],
        );
        assert!(matches!(
            check(with_stranger),
            Err(Reject::TooFewMlDsaSignatures {
                valid: 1,
                required: 2,
                ..
            })
        ));
        // Nobody listed signed.
        assert!(matches!(
            check(evil.sign_targets(&t)),
            Err(Reject::TooFewMlDsaSignatures {
                valid: 0,
                required: 2,
                ..
            })
        ));
        // Each kind of signature is counted to its own threshold: two ML-DSA-65
        // signatures and one SLH-DSA signature are one SLH-DSA signature short.
        let second_ml_dsa = k2.ml_dsa_only(ReleaseDocument::Targets, &payload);
        assert!(matches!(
            check(signed_also(&k1.sign_targets(&t), &[&second_ml_dsa])),
            Err(Reject::TooFewSlhDsaSignatures {
                document: "targets",
                valid: 1,
                required: 2
            })
        ));
        // The two kinds need not come from the same holders.
        let second_slh_dsa = k3.slh_dsa_only(ReleaseDocument::Targets, &payload);
        check(signed_also(
            &k1.sign_targets(&t),
            &[&second_ml_dsa, &second_slh_dsa],
        ))
        .unwrap();
        // Two listed holders: accepted, whichever two.
        check(signed_also(&k1.sign_targets(&t), &[&k3.sign_targets(&t)])).unwrap();
        check(signed_also(
            &k2.sign_targets(&t),
            &[&k3.sign_targets(&t), &k1.sign_targets(&t)],
        ))
        .unwrap();
        // The thresholds are separate numbers.
        let one_and_two = TrustRoot {
            targets_ml_dsa_threshold: 1,
            ..two_of_three.clone()
        };
        check_under(
            signed_also(&k1.sign_targets(&t), &[&second_slh_dsa]),
            &one_and_two,
        )
        .unwrap();
        assert!(matches!(
            check_under(k1.sign_targets(&t), &one_and_two),
            Err(Reject::TooFewSlhDsaSignatures {
                valid: 1,
                required: 2,
                ..
            })
        ));

        // The libraries document is the release keys' too.
        let v = verified_targets();
        let l = good_libraries();
        let e = verify_libraries(&k1.sign_libraries(&l), &two_of_three, &v).unwrap_err();
        assert!(
            matches!(
                e,
                Reject::TooFewMlDsaSignatures {
                    document: "libraries",
                    valid: 1,
                    required: 2
                }
            ),
            "{e}"
        );
        verify_libraries(
            &signed_also(&k1.sign_libraries(&l), &[&k2.sign_libraries(&l)]),
            &two_of_three,
            &v,
        )
        .unwrap();
    }

    #[test]
    fn the_timestamp_role_has_its_own_threshold() {
        let (tk, s1, s2) = (Key::new(1), Key::new(2), Key::new(6));
        let json = serde_json::json!({
            "targets_ml_dsa": [hex::encode(tk.ml_dsa())],
            "targets_slh_dsa": [hex::encode(tk.slh_dsa())],
            "timestamp_ml_dsa": [hex::encode(s1.ml_dsa()), hex::encode(s2.ml_dsa())],
            "timestamp_ml_dsa_threshold": 2,
        });
        let r = TrustRoot::from_json(json.to_string().as_bytes()).unwrap();
        let t = good_targets();
        let targets_file = tk.sign_targets(&t);
        let ts = timestamp_for(&t, &targets_file, 11, NOW - HOUR, 24 * HOUR);
        let e = verify(&s1.sign_timestamp(&ts), &targets_file, &r, &local(), NOW).unwrap_err();
        assert!(
            matches!(
                e,
                Reject::TooFewMlDsaSignatures {
                    document: "timestamp",
                    valid: 1,
                    required: 2
                }
            ),
            "{e}"
        );
        let both = signed_also(&s1.sign_timestamp(&ts), &[&s2.sign_timestamp(&ts)]);
        verify(&both, &targets_file, &r, &local(), NOW).unwrap();
    }

    #[test]
    fn a_trusted_keys_file_that_cannot_be_satisfied_soundly_is_refused() {
        let (k1, k2) = (Key::new(1), Key::new(3));
        for (role, h1, h2) in [
            (
                "targets_ml_dsa",
                hex::encode(k1.ml_dsa()),
                hex::encode(k2.ml_dsa()),
            ),
            (
                "targets_slh_dsa",
                hex::encode(k1.slh_dsa()),
                hex::encode(k2.slh_dsa()),
            ),
            (
                "timestamp_ml_dsa",
                hex::encode(k1.ml_dsa()),
                hex::encode(k2.ml_dsa()),
            ),
        ] {
            let file = |keys: Vec<&String>, threshold: u64| {
                let mut json = serde_json::Map::new();
                json.insert(role.to_string(), serde_json::json!(keys));
                json.insert(format!("{role}_threshold"), serde_json::json!(threshold));
                TrustRoot::from_json(serde_json::Value::Object(json).to_string().as_bytes())
            };
            file(vec![&h1, &h2], 2).unwrap();
            // A threshold of 0 would take an unsigned document; one above the keys listed can never be met.
            assert!(file(vec![&h1, &h2], 0).is_err(), "{role}");
            assert!(file(vec![&h1, &h2], 3).is_err(), "{role}");
            // One key listed twice would be one holder counted as two.
            assert!(file(vec![&h1, &h1], 2).is_err(), "{role}");
        }
        assert!(TrustRoot::from_json(br#"{"version":0}"#).is_err());
    }

    #[test]
    fn a_key_set_changes_only_by_the_thresholds_of_the_keys_it_replaces() {
        let (k1, k2, k3, sk) = (Key::new(1), Key::new(3), Key::new(4), Key::new(2));
        let (thief, k5) = (Key::new(9), Key::new(5));
        let current = TrustRoot::from_json(&keys_file(1, &[&k1, &k2, &k3], 2, &sk)).unwrap();

        // Whoever stole k1 offers a key set of their own with a threshold of 1.
        let theirs = keys_file(2, &[&thief], 1, &sk);
        let offered = signed_also(&k1.sign_root(&theirs), &[&thief.sign_root(&theirs)]);
        let e = rotate(&current, &offered).unwrap_err();
        assert!(
            matches!(
                e,
                Reject::TooFewMlDsaSignatures {
                    document: "root",
                    valid: 1,
                    required: 2
                }
            ),
            "{e}"
        );
        // The same key set with only the threshold lowered is refused the same way.
        let lowered = keys_file(2, &[&k1, &k2, &k3], 1, &sk);
        assert!(matches!(
            rotate(&current, &k1.sign_root(&lowered)),
            Err(Reject::TooFewMlDsaSignatures {
                valid: 1,
                required: 2,
                ..
            })
        ));

        // Two holders replace k3 with k5: the old thresholds sign, and so does the new set.
        let next_file = keys_file(2, &[&k1, &k2, &k5], 2, &sk);
        let signed = signed_also(&k1.sign_root(&next_file), &[&k2.sign_root(&next_file)]);
        assert!(signed.len() <= MAX_ROOT_BYTES);
        let (next, kept) = rotate(&current, &signed).unwrap();
        assert_eq!(kept, next_file);
        assert_eq!(next, TrustRoot::from_json(&next_file).unwrap());
        assert_eq!(
            (
                next.version,
                next.targets_ml_dsa_threshold,
                next.targets_slh_dsa_threshold
            ),
            (2, 2, 2)
        );
        assert!(
            next.targets_ml_dsa.contains(&k5.ml_dsa()) && !next.targets_ml_dsa.contains(&k3.ml_dsa())
        );
        assert!(
            next.targets_slh_dsa.contains(&k5.slh_dsa())
                && !next.targets_slh_dsa.contains(&k3.slh_dsa())
        );

        // A change of keys takes both kinds of signature, like a release: the
        // ML-DSA-65 signatures of two holders and the SLH-DSA signature of one are not enough.
        let short = signed_also(
            &k1.sign_root(&next_file),
            &[&k2.ml_dsa_only(ReleaseDocument::Root, &next_file)],
        );
        assert!(matches!(
            rotate(&current, &short),
            Err(Reject::TooFewSlhDsaSignatures {
                document: "root",
                valid: 1,
                required: 2
            })
        ));

        // A key set its own keys did not sign to its own threshold could not sign a release.
        let all_new = keys_file(2, &[&k5, &thief], 2, &sk);
        let by_old_only = signed_also(&k1.sign_root(&all_new), &[&k2.sign_root(&all_new)]);
        assert!(matches!(
            rotate(&current, &by_old_only),
            Err(Reject::TooFewMlDsaSignatures {
                valid: 0,
                required: 2,
                ..
            })
        ));
        // Nor is a key set adopted that lists no key of one kind: it could sign nothing.
        let no_slh_dsa = serde_json::json!({
            "version": 2,
            "targets_ml_dsa": [hex::encode(k1.ml_dsa())],
            "timestamp_ml_dsa": [hex::encode(sk.ml_dsa())],
        })
        .to_string()
        .into_bytes();
        let signed_no_slh = signed_also(&k1.sign_root(&no_slh_dsa), &[&k2.sign_root(&no_slh_dsa)]);
        assert!(matches!(
            rotate(&current, &signed_no_slh),
            Err(Reject::NoKeys("targets_slh_dsa"))
        ));

        // One step at a time, and never back: number 3 is not next after 1, and number 2 is not next after 2.
        let skipping = keys_file(3, &[&k1, &k2, &k5], 2, &sk);
        let e = rotate(
            &current,
            &signed_also(&k1.sign_root(&skipping), &[&k2.sign_root(&skipping)]),
        )
        .unwrap_err();
        assert!(
            matches!(
                e,
                Reject::RootVersion {
                    got: 3,
                    expected: 2
                }
            ),
            "{e}"
        );
        let e = rotate(&next, &signed).unwrap_err();
        assert!(
            matches!(
                e,
                Reject::RootVersion {
                    got: 2,
                    expected: 3
                }
            ),
            "{e}"
        );
        // A root signature is no targets signature: the domains differ.
        let t = good_targets();
        let as_root = k1.sign_root(&serde_json::to_vec(&t).unwrap());
        let ts = timestamp_for(&t, &as_root, 11, NOW - HOUR, 24 * HOUR);
        assert!(matches!(
            verify(
                &sk.sign_timestamp(&ts),
                &as_root,
                &root(&k1, &sk),
                &local(),
                NOW
            ),
            Err(Reject::TooFewMlDsaSignatures { valid: 0, .. })
        ));
    }

    /// The publisher's side: a document is built unsigned and each key adds
    /// its signature.
    #[test]
    fn signatures_are_added_to_an_unsigned_document_one_key_at_a_time() {
        let (tk, sk) = (Key::new(1), Key::new(2));
        let r = root(&tk, &sk);
        let t = good_targets();
        let unsigned = envelope(&serde_json::to_vec(&t).unwrap(), Vec::new());
        let with_ml_dsa =
            add_ml_dsa_signature(ReleaseDocument::Targets, &unsigned, tk.ml_dsa_signing_key())
                .unwrap();
        let targets_file = add_slh_dsa_signature(
            ReleaseDocument::Targets,
            &with_ml_dsa,
            tk.slh_dsa_signing_key(),
        )
        .unwrap();
        let ts = timestamp_for(&t, &targets_file, 11, NOW - HOUR, 24 * HOUR);
        let unsigned_ts = envelope(&serde_json::to_vec(&ts).unwrap(), Vec::new());
        let timestamp =
            add_ml_dsa_signature(ReleaseDocument::Timestamp, &unsigned_ts, sk.ml_dsa_signing_key())
                .unwrap();
        verify(&timestamp, &targets_file, &r, &local(), NOW).unwrap();
        // Unsigned, or half signed, it is refused.
        let ts_of = |file: &[u8]| {
            sk.sign_timestamp(&timestamp_for(&t, file, 11, NOW - HOUR, 24 * HOUR))
        };
        assert!(verify(&ts_of(&unsigned), &unsigned, &r, &local(), NOW).is_err());
        assert!(verify(&ts_of(&with_ml_dsa), &with_ml_dsa, &r, &local(), NOW).is_err());

        // A key signs a document once, a document is signed as what it is, and
        // a timestamp takes no SLH-DSA signature.
        assert!(
            add_ml_dsa_signature(ReleaseDocument::Targets, &with_ml_dsa, tk.ml_dsa_signing_key())
                .is_err()
        );
        assert!(
            add_ml_dsa_signature(ReleaseDocument::Libraries, &unsigned, tk.ml_dsa_signing_key())
                .is_err()
        );
        assert!(
            add_ml_dsa_signature(ReleaseDocument::Timestamp, &unsigned, sk.ml_dsa_signing_key())
                .is_err()
        );
        assert!(
            add_slh_dsa_signature(
                ReleaseDocument::Timestamp,
                &unsigned_ts,
                sk.slh_dsa_signing_key()
            )
            .is_err()
        );
        let mut old = t.clone();
        old.spec = "tenzro-update/2".into();
        let old = envelope(&serde_json::to_vec(&old).unwrap(), Vec::new());
        assert!(
            add_ml_dsa_signature(ReleaseDocument::Targets, &old, tk.ml_dsa_signing_key()).is_err()
        );
    }

    #[test]
    fn a_trusted_keys_file_names_the_release_log_by_its_key_and_names_none_by_default() {
        let (tk, sk) = (Key::new(1), Key::new(2));
        assert!(root(&tk, &sk).release_log.is_none());
        let (log, _) = tlog::LogSigner::generate("example.org/release-log").unwrap();
        let file = |release_log: &str| {
            TrustRoot::from_json(
                serde_json::json!({
                    "targets_ml_dsa": [hex::encode(tk.ml_dsa())],
                    "targets_slh_dsa": [hex::encode(tk.slh_dsa())],
                    "timestamp_ml_dsa": [hex::encode(sk.ml_dsa())],
                    "release_log": release_log,
                })
                .to_string()
                .as_bytes(),
            )
        };
        assert_eq!(
            file(&log.key().vkey()).unwrap().release_log.as_ref(),
            Some(log.key())
        );
        assert!(file("example.org/release-log").is_err());
        assert!(file("").is_err());

        // The digest the log records is the payload's, whoever signed and however many did.
        let t = good_targets();
        let one = tk.sign_targets(&t);
        let two = signed_also(&one, &[&sk.sign_targets(&t)]);
        assert_eq!(payload_sha256(&one).unwrap(), payload_sha256(&two).unwrap());
        assert_eq!(
            payload_sha256(&one).unwrap(),
            hex::encode(Sha256::digest(serde_json::to_vec(&t).unwrap()))
        );
        assert!(payload_sha256(b"{}").is_err());
    }
}
