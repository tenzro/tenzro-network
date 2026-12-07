//! `tenzro release notice sign|verify|publish`: the publisher's side of
//! release notices (`docs/UPDATE-NOTICE.md`); `tenzro release ml-dsa
//! keygen|sign` and `tenzro release slh-dsa keygen|sign`: the signatures on
//! the update metadata (`docs/UPDATE-MANIFEST.md`); and `tenzro release log
//! keygen|append|checkpoint|prove|verify`: the release log, an append-only
//! Merkle tree of release records kept as static files (C2SP tlog-tiles).
//!
//! A release is authorised by ML-DSA-65 and SLH-DSA-SHAKE-192s signatures,
//! both always: `targets`, `libraries` and a root document take both, a
//! `timestamp` takes ML-DSA-65 alone. The channel tool builds each document
//! unsigned; `ml-dsa sign` and `slh-dsa sign` add the signatures. The keys
//! are owner-only files the release holders keep offline. Nothing here
//! reaches the network.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};
use tenzro_crypto::slh_dsa::{SLH_DSA_PARAMETER_SET, SlhDsaSigningKey};
use tenzro_update_notice::notice::{self, Notice, Policy, Version};

use crate::commands::update::manifest::{self, ReleaseDocument};
use crate::commands::update::tlog;
use crate::output;

/// Release process commands
#[derive(Debug, Subcommand)]
pub enum ReleaseCommand {
    /// Release notices: the signed message that tells nodes a release exists
    #[command(subcommand)]
    Notice(NoticeCommand),
    /// The ML-DSA-65 signature every update document carries
    #[command(subcommand, name = "ml-dsa")]
    MlDsa(MlDsaCommand),
    /// The SLH-DSA signature every targets, libraries and root document carries beside its ML-DSA-65 one
    #[command(subcommand, name = "slh-dsa")]
    SlhDsa(SlhDsaCommand),
    /// The release log: the public, append-only list of releases, as static files with signed checkpoints
    #[command(subcommand)]
    Log(LogCommand),
}

/// `tenzro release ml-dsa`
#[derive(Debug, Subcommand)]
pub enum MlDsaCommand {
    /// Make an ML-DSA-65 key in a file: a release holder's, or the timestamp role's
    ///
    /// ML-DSA-65 (FIPS 204) signs every update document. The 32-byte seed is written as one
    /// line of hex, readable by its owner only. A release holder keeps the file offline. Prints
    /// the public key in the form a trusted keys file takes in `targets_ml_dsa`, or in
    /// `timestamp_ml_dsa` for the key that signs timestamps.
    Keygen(MlDsaKeygenCmd),
    /// Add the ML-DSA-65 signature to a targets.json, libraries.json, root document or timestamp.json
    ///
    /// Run it on the unsigned document `update-channel.py` wrote. Sign `targets` with every
    /// key, ML-DSA-65 and SLH-DSA, before `update-channel.py timestamp`: the timestamp pins
    /// the bytes of targets.json. A timestamp is complete with this signature alone.
    Sign(MlDsaSignCmd),
}

/// `tenzro release slh-dsa`
#[derive(Debug, Subcommand)]
pub enum SlhDsaCommand {
    /// Make the release holder's SLH-DSA-SHAKE-192s key in a file
    ///
    /// SLH-DSA-SHAKE-192s (FIPS 205) is the hash-based signature every `targets`, `libraries`
    /// and root document carries beside the ML-DSA-65 one; both are always required. The secret
    /// key is written to a file as one line of hex, readable by its owner only (mode 0600; on
    /// Windows the file takes the access list of its folder). Keep the file offline with the
    /// release holder.
    ///
    /// Prints the public key in the form a trusted keys file takes in `targets_slh_dsa`.
    Keygen(SlhDsaKeygenCmd),
    /// Add the SLH-DSA signature to a targets.json, libraries.json or root document
    ///
    /// Run it on the document `update-channel.py` wrote, before or after `ml-dsa sign`, and for
    /// `targets` before `update-channel.py timestamp`: the timestamp pins the bytes of
    /// targets.json. The signing key is the file `tenzro release slh-dsa keygen` wrote. A
    /// signature takes a few seconds. A timestamp takes no SLH-DSA signature.
    Sign(SlhDsaSignCmd),
}

/// `tenzro release notice`
#[derive(Debug, Subcommand)]
pub enum NoticeCommand {
    /// Prepare and finish the release signing run
    Sign(SignCmd),
    /// Check a signed notice the way a node does
    Verify(VerifyCmd),
    /// Put a verified notice into a release directory as notice.json
    Publish(PublishCmd),
}

impl ReleaseCommand {
    pub fn execute(&self) -> Result<()> {
        match self {
            Self::Notice(NoticeCommand::Sign(c)) => c.execute(),
            Self::Notice(NoticeCommand::Verify(c)) => c.execute(),
            Self::Notice(NoticeCommand::Publish(c)) => c.execute(),
            Self::MlDsa(MlDsaCommand::Keygen(c)) => c.execute(),
            Self::MlDsa(MlDsaCommand::Sign(c)) => c.execute(),
            Self::SlhDsa(SlhDsaCommand::Keygen(c)) => c.execute(),
            Self::SlhDsa(SlhDsaCommand::Sign(c)) => c.execute(),
            Self::Log(LogCommand::Keygen(c)) => c.execute(),
            Self::Log(LogCommand::Append(c)) => c.execute(),
            Self::Log(LogCommand::Checkpoint(c)) => c.execute(),
            Self::Log(LogCommand::Prove(c)) => c.execute(),
            Self::Log(LogCommand::Verify(c)) => c.execute(),
        }
    }
}

fn now_ms() -> u64 {
    chrono::Utc::now().timestamp_millis().max(0) as u64
}

fn read_public_key(path: &Path) -> Result<Vec<u8>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    Ok(notice::public_key_from_hex(&text)?)
}

/// `tenzro release notice sign`
#[derive(Debug, Parser)]
pub struct SignCmd {
    /// The unsigned notice, JSON. `issued_ms` and `expires_ms` of 0 are filled (now, and 30 days on).
    notice: Option<PathBuf>,
    /// Write the signed notice here.
    #[arg(long)]
    out: Option<PathBuf>,
    /// A file holding the hex seed of an ML-DSA-65 key the tests sign with. It is not a command-line argument.
    #[cfg(test)]
    #[arg(skip)]
    test_key: Option<PathBuf>,
    /// Release signing run, step 1: write `payload.json` and `notice.msg` (the bytes the release key signs) into this directory.
    #[arg(long, conflicts_with = "finish")]
    prepare: Option<PathBuf>,
    /// Release signing run, step 2: the directory `--prepare` wrote; attach `--signature`.
    #[arg(long, requires_all = ["signature", "public_key", "out"])]
    finish: Option<PathBuf>,
    /// The signature the release signing run made over `notice.msg`: a file holding hex or base64 of an ML-DSA-65 signature.
    #[arg(long)]
    signature: Option<PathBuf>,
    /// The ML-DSA-65 release public key, a file holding its hex.
    #[arg(long)]
    public_key: Option<PathBuf>,
    /// Something the release ships, as `<platform>:<name>=<path>`; its digest goes into the notice so
    /// that what is installed can check itself. `<name>` is `tenzro`, `tenzro-node` or `tenzro-tui`;
    /// `<platform>` is `<arch>-<os>`, or `any` for what every platform shares. A file's digest is its
    /// SHA-256; a directory's is the hash of its sorted file list. Repeatable. It replaces any
    /// `artifacts` the notice file names: the digests are of the files given here.
    #[arg(
        long = "artifact",
        value_name = "PLATFORM:NAME=PATH",
        conflicts_with = "finish"
    )]
    artifacts: Vec<String>,
}

/// The notice entry for one `--artifact <platform>:<name>=<path>`.
fn artifact_entry(spec: &str) -> Result<notice::Artifact> {
    let (label, path) = spec
        .split_once('=')
        .with_context(|| format!("--artifact {spec}: expected <platform>:<name>=<path>"))?;
    let (platform, name) = label
        .split_once(':')
        .with_context(|| format!("--artifact {spec}: expected <platform>:<name>=<path>"))?;
    let sha256 = notice::artifact_digest(std::path::Path::new(path))
        .with_context(|| format!("--artifact {spec}: digest of {path}"))?;
    Ok(notice::Artifact {
        platform: platform.to_string(),
        name: name.to_string(),
        sha256,
    })
}

impl SignCmd {
    fn execute(&self) -> Result<()> {
        if let Some(dir) = &self.finish {
            let payload = std::fs::read(dir.join("payload.json"))
                .with_context(|| format!("read {}/payload.json", dir.display()))?;
            let sig = std::fs::read_to_string(self.signature.as_ref().expect("clap requires it"))?;
            let key = read_public_key(self.public_key.as_ref().expect("clap requires it"))?;
            let signed = notice::assemble(&payload, &key, &sig)?;
            let out = self.out.as_ref().expect("clap requires it");
            std::fs::write(out, &signed).with_context(|| format!("write {}", out.display()))?;
            output::print_success(&format!(
                "Signed notice written to {}. Check it with: tenzro release notice verify {}",
                out.display(),
                out.display()
            ));
            return Ok(());
        }
        let Some(path) = &self.notice else {
            bail!("give the notice file to sign");
        };
        let mut n: Notice = serde_json::from_slice(
            &std::fs::read(path).with_context(|| format!("read {}", path.display()))?,
        )
        .with_context(|| format!("{} is not a notice document", path.display()))?;
        if n.issued_ms == 0 {
            n.issued_ms = now_ms();
        }
        if n.expires_ms == 0 {
            n.expires_ms = n.issued_ms + 30 * 24 * 3600 * 1000;
        }
        if !self.artifacts.is_empty() {
            n.artifacts = self
                .artifacts
                .iter()
                .map(|spec| artifact_entry(spec))
                .collect::<Result<_>>()?;
        }
        n.check_shape()?;
        let payload = serde_json::to_vec(&n)?;
        if let Some(dir) = &self.prepare {
            std::fs::create_dir_all(dir)?;
            std::fs::write(dir.join("payload.json"), &payload)?;
            let msg = notice::signing_message(&payload);
            std::fs::write(dir.join("notice.msg"), &msg)?;
            output::print_success(&format!(
                "Wrote {0}/payload.json and {0}/notice.msg",
                dir.display()
            ));
            output::print_field("SHA-256 of notice.msg", &hex::encode(Sha256::digest(&msg)));
            println!(
                "Read the release, version, severity and every archive digest in payload.json against the build record, then sign notice.msg with the release key in the release signing run, and finish with --finish."
            );
            return Ok(());
        }
        #[cfg(test)]
        if let Some(key_path) = &self.test_key {
            return self.sign_with_key_file(key_path, path, &payload);
        }
        bail!("give --prepare for the release signing run, or --finish to attach its signature");
    }

    /// Signs with a key whose seed is read from a file. Compiled for tests only: a release build has no
    /// code path that reads a notice signing key from a file.
    #[cfg(test)]
    fn sign_with_key_file(&self, key_path: &Path, path: &Path, payload: &[u8]) -> Result<()> {
        let seed: [u8; 32] = hex::decode(
            std::fs::read_to_string(key_path)
                .with_context(|| format!("read {}", key_path.display()))?
                .trim(),
        )?
        .try_into()
        .map_err(|_| anyhow!("an ML-DSA-65 seed is 32 bytes"))?;
        let key = notice::LocalKey::from_seed(&seed);
        let signed = key.sign(payload);
        let out = self
            .out
            .clone()
            .unwrap_or_else(|| path.with_extension("signed.json"));
        std::fs::write(&out, &signed).with_context(|| format!("write {}", out.display()))?;
        output::print_success(&format!("Signed; written to {}.", out.display()));
        Ok(())
    }
}

/// `tenzro release notice verify`
#[derive(Debug, Parser)]
pub struct VerifyCmd {
    /// The signed notice.
    signed: PathBuf,
    /// The ML-DSA-65 release public key to verify against, a file holding its hex.
    #[arg(long)]
    public_key: PathBuf,
    /// The channel the notice must be for.
    #[arg(long, default_value = "stable")]
    channel: String,
    /// The release to treat as running, for the downgrade check.
    #[arg(long, default_value = "0.0.0")]
    running: String,
    /// The clock to check expiry against, Unix milliseconds; default now.
    #[arg(long)]
    now_ms: Option<u64>,
}

fn verify_file(
    path: &Path,
    key: &Path,
    channel: &str,
    running: &str,
    now: u64,
) -> Result<Notice> {
    let keys = vec![read_public_key(key)?];
    let running: Version = running.parse().map_err(|e: String| anyhow::anyhow!(e))?;
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    Ok(notice::verify(
        &bytes,
        &Policy {
            keys: &keys,
            channel,
            running,
            now_ms: now,
        },
    )?)
}

impl VerifyCmd {
    fn execute(&self) -> Result<()> {
        let n = verify_file(
            &self.signed,
            &self.public_key,
            &self.channel,
            &self.running,
            self.now_ms.unwrap_or_else(now_ms),
        )?;
        output::print_success(&format!(
            "Valid notice: tenzro {} on {}, severity {}",
            n.version,
            n.channel,
            n.severity.as_str()
        ));
        output::print_field(
            "Platforms",
            &n.platforms
                .iter()
                .map(|p| p.platform.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        );
        for a in &n.artifacts {
            output::print_field(&format!("{} on {}", a.name, a.platform), &a.sha256);
        }
        output::print_field("Expires (unix ms)", &n.expires_ms.to_string());
        Ok(())
    }
}

/// `tenzro release notice publish`
#[derive(Debug, Parser)]
pub struct PublishCmd {
    /// The signed notice.
    signed: PathBuf,
    /// The release directory (the channel's files); the notice becomes `notice.json` in it.
    #[arg(long)]
    dir: PathBuf,
    /// The ML-DSA-65 release public key to verify against, a file holding its hex.
    #[arg(long)]
    public_key: PathBuf,
    /// The channel the notice must be for.
    #[arg(long, default_value = "stable")]
    channel: String,
}

impl PublishCmd {
    fn execute(&self) -> Result<()> {
        let n = verify_file(
            &self.signed,
            &self.public_key,
            &self.channel,
            "0.0.0",
            now_ms(),
        )?;
        let target = self.dir.join("notice.json");
        // A notice older than the one already there would roll nodes' view back.
        if target.is_file()
            && let Ok(held) = verify_file(
                &target,
                &self.public_key,
                &self.channel,
                "0.0.0",
                now_ms(),
            )
            && n.order() < held.order()
        {
            bail!(
                "{} already holds tenzro {} (signed later); not replacing it with {}",
                target.display(),
                held.version,
                n.version
            );
        }
        let bytes = std::fs::read(&self.signed)?;
        std::fs::create_dir_all(&self.dir)?;
        let tmp = self.dir.join("notice.json.tmp");
        std::fs::write(&tmp, &bytes)?;
        std::fs::rename(&tmp, &target)?;
        output::print_success(&format!(
            "Published tenzro {} to {}",
            n.version,
            target.display()
        ));
        println!(
            "The release process uploads it with the channel's other files; nodes then fetch it and pass it on."
        );
        Ok(())
    }
}

// `tenzro release ml-dsa keygen`
#[derive(Debug, Parser)]
pub struct MlDsaKeygenCmd {
    /// Write the seed here: one line of hex, owner-only. A key file is written once; an existing file is refused.
    #[arg(long)]
    out: PathBuf,
}

fn print_ml_dsa_public(key: &tenzro_crypto::pq::MlDsaSigningKey) {
    output::print_field(
        "ML-DSA-65 public key (an entry of `targets_ml_dsa`, or of `timestamp_ml_dsa`)",
        &hex::encode(key.verifying_key_bytes()),
    );
    output::print_field("Key id", &manifest::ml_dsa_key_id(key.verifying_key_bytes()));
}

/// Reads the key file `keygen` wrote. A file others can read is refused.
fn read_ml_dsa_key(path: &Path) -> Result<tenzro_crypto::pq::MlDsaSigningKey> {
    refuse_shared_key_file(path, "an ML-DSA-65 key file")?;
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let seed = hex::decode(text.trim())
        .with_context(|| format!("{} is not an ML-DSA-65 key file", path.display()))?;
    tenzro_crypto::pq::MlDsaSigningKey::from_seed(&seed)
        .with_context(|| format!("{} is not an ML-DSA-65 key file", path.display()))
}

impl MlDsaKeygenCmd {
    fn execute(&self) -> Result<()> {
        if self.out.exists() {
            bail!("{} exists; a key file is written once", self.out.display());
        }
        let key = tenzro_crypto::pq::MlDsaSigningKey::generate();
        let mut line = hex::encode(key.seed_bytes());
        line.push('\n');
        crate::private_file::write_private(&self.out, line.as_bytes())
            .with_context(|| format!("write {}", self.out.display()))?;
        output::print_success(&format!(
            "Wrote the ML-DSA-65 seed to {} (keep it offline)",
            self.out.display()
        ));
        print_ml_dsa_public(&key);
        Ok(())
    }
}

// `tenzro release ml-dsa sign`
#[derive(Debug, Parser)]
pub struct MlDsaSignCmd {
    /// The document: targets.json, libraries.json, a root document or timestamp.json.
    file: PathBuf,
    /// The seed file `tenzro release ml-dsa keygen` wrote.
    #[arg(long)]
    key: PathBuf,
    /// Which document the file is.
    #[arg(long, value_enum)]
    doc: ReleaseDocument,
    /// Write the document with the signature added here. Default: replace the file.
    #[arg(long)]
    out: Option<PathBuf>,
}

impl MlDsaSignCmd {
    fn execute(&self) -> Result<()> {
        let key = read_ml_dsa_key(&self.key)?;
        let document =
            std::fs::read(&self.file).with_context(|| format!("read {}", self.file.display()))?;
        let cosigned = manifest::add_ml_dsa_signature(self.doc, &document, &key)
            .map_err(|e| anyhow::anyhow!("{}: {e}", self.file.display()))?;
        let out = self.out.as_ref().unwrap_or(&self.file);
        let tmp = PathBuf::from(format!("{}.tmp", out.display()));
        std::fs::write(&tmp, &cosigned).with_context(|| format!("write {}", tmp.display()))?;
        std::fs::rename(&tmp, out).with_context(|| format!("write {}", out.display()))?;
        output::print_success(&format!("Added the ML-DSA-65 signature to {}", out.display()));
        print_ml_dsa_public(&key);
        if self.doc == ReleaseDocument::Targets {
            println!(
                "Make the timestamp after the last signature: it pins the bytes of targets.json."
            );
        }
        Ok(())
    }
}

// `tenzro release slh-dsa keygen`
#[derive(Debug, Parser)]
pub struct SlhDsaKeygenCmd {
    /// Write the secret key here: one line of hex, owner-only. A key file is written once; an existing file is refused.
    #[arg(long)]
    out: PathBuf,
}

/// The line a trusted keys file lists in `targets_slh_dsa` for `key`.
fn slh_dsa_trusted_entry(key: &SlhDsaSigningKey) -> String {
    hex::encode(key.verifying_key_bytes())
}

fn print_slh_dsa_public(key: &SlhDsaSigningKey) {
    output::print_field(
        &format!("{SLH_DSA_PARAMETER_SET} public key (an entry of `targets_slh_dsa`)"),
        &slh_dsa_trusted_entry(key),
    );
    output::print_field(
        "Key id",
        &manifest::slh_dsa_key_id(key.verifying_key_bytes()),
    );
}

/// Reads the key file `keygen` wrote. A file others can read is refused.
fn read_slh_dsa_key(path: &Path) -> Result<SlhDsaSigningKey> {
    refuse_shared_key_file(path, "an SLH-DSA key file")?;
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    SlhDsaSigningKey::from_secret_hex(text)
        .with_context(|| format!("{} is not an SLH-DSA key file", path.display()))
}

impl SlhDsaKeygenCmd {
    fn execute(&self) -> Result<()> {
        if self.out.exists() {
            bail!("{} exists; a key file is written once", self.out.display());
        }
        let key = SlhDsaSigningKey::generate();
        let mut line = key.secret_hex();
        line.push('\n');
        crate::private_file::write_private(&self.out, line.as_bytes())
            .with_context(|| format!("write {}", self.out.display()))?;
        output::print_success(&format!(
            "Wrote the {SLH_DSA_PARAMETER_SET} secret key to {} (keep it offline)",
            self.out.display()
        ));
        print_slh_dsa_public(&key);
        Ok(())
    }
}

// `tenzro release slh-dsa sign`
#[derive(Debug, Parser)]
pub struct SlhDsaSignCmd {
    /// The document: targets.json, libraries.json or a root document.
    file: PathBuf,
    /// The SLH-DSA secret key file `tenzro release slh-dsa keygen` wrote.
    #[arg(long)]
    key: PathBuf,
    /// Which document the file is.
    #[arg(long, value_enum)]
    doc: ReleaseDocument,
    /// Write the document with the signature added here. Default: replace the file.
    #[arg(long)]
    out: Option<PathBuf>,
}

impl SlhDsaSignCmd {
    fn execute(&self) -> Result<()> {
        let key = read_slh_dsa_key(&self.key)?;
        let document =
            std::fs::read(&self.file).with_context(|| format!("read {}", self.file.display()))?;
        let cosigned = manifest::add_slh_dsa_signature(self.doc, &document, &key)
            .map_err(|e| anyhow::anyhow!("{}: {e}", self.file.display()))?;
        let out = self.out.as_ref().unwrap_or(&self.file);
        let tmp = PathBuf::from(format!("{}.tmp", out.display()));
        std::fs::write(&tmp, &cosigned).with_context(|| format!("write {}", tmp.display()))?;
        std::fs::rename(&tmp, out).with_context(|| format!("write {}", out.display()))?;
        output::print_success(&format!(
            "Added the {SLH_DSA_PARAMETER_SET} signature to {}",
            out.display()
        ));
        print_slh_dsa_public(&key);
        if self.doc == ReleaseDocument::Targets {
            println!(
                "Make the timestamp after the last signature: it pins the bytes of targets.json."
            );
        }
        Ok(())
    }
}

// `tenzro release log`

/// `tenzro release log`
#[derive(Debug, Subcommand)]
pub enum LogCommand {
    /// Make the key the release log's checkpoints are signed with, in a file (ML-DSA-65)
    ///
    /// The release log is the public, append-only list of releases (`docs/UPDATE-MANIFEST.md`).
    /// Its checkpoints are C2SP signed notes; this writes the note signing key as one line,
    /// readable by its owner only, and prints the public key in the form a trusted keys file
    /// takes in `release_log`. Whoever holds the file can sign a tree head, and nothing else: a
    /// release still needs the release keys' signatures.
    Keygen(LogKeygenCmd),
    /// Add a release's record to the log's files (version, commit, SHA256SUMS and metadata digests)
    ///
    /// Run it once the release's `targets.json` (and `libraries.json`) carry every signature
    /// they will carry. The record is added to the entry bundles and hash tiles under the log
    /// directory (the C2SP tlog-tiles layout); nothing already written is changed. Sign the new
    /// tree head with `tenzro release log checkpoint` afterwards.
    Append(LogAppendCmd),
    /// Sign the log's tree head: the checkpoint that machines, mirrors and auditors read
    ///
    /// Refused when the files are not an extension of the log the checkpoint already in the
    /// directory was signed for: a log only grows.
    Checkpoint(LogCheckpointCmd),
    /// Write the proof that a release is in the log (an RFC 6962 inclusion proof)
    ///
    /// The proof is a small JSON file anybody can check with `tenzro release log verify --proof`
    /// and the log's public key, without the log. With `--since` it also carries the proof that
    /// the log of an older checkpoint is a prefix of this one.
    Prove(LogProveCmd),
    /// Check a log directory, or one proof, against the log's public key
    ///
    /// With `--log`: the checkpoint is signed by the key, the records add up to its tree head,
    /// and every tile on disk is the one of those records. With `--proof`: the record is in the
    /// log of the proof's checkpoint. With `--since`, an older checkpoint: the log it was signed
    /// for is a prefix of this one.
    Verify(LogVerifyCmd),
}

/// A key file others can read is refused.
fn refuse_shared_key_file(path: &Path, what: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("read {}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            bail!(
                "{} can be read by others (mode {:o}); {what} is owner-only (chmod 600)",
                path.display(),
                mode & 0o777
            );
        }
    }
    #[cfg(not(unix))]
    let _ = (path, what);
    Ok(())
}

fn replace_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    std::fs::write(&tmp, bytes).with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("write {}", path.display()))
}

/// The records a log directory holds, read from its entry bundles in order.
fn read_log(dir: &Path) -> Result<Vec<Vec<u8>>> {
    let read = |path: &Path, width: usize| -> Result<Vec<Vec<u8>>> {
        let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
        tlog::parse_bundle(&bytes, width).map_err(|e| anyhow!("{}: {e}", path.display()))
    };
    let mut entries = Vec::new();
    for n in 0u64.. {
        let full = dir.join(tlog::tile_path("entries", n, tlog::TILE_WIDTH));
        if full.is_file() {
            entries.extend(read(&full, tlog::TILE_WIDTH)?);
            continue;
        }
        // The last bundle is partial; the widest one written is the current one.
        let partials = PathBuf::from(format!("{}.p", full.display()));
        let widest = std::fs::read_dir(&partials)
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<usize>().ok())
            .filter(|w| (1..tlog::TILE_WIDTH).contains(w))
            .max();
        if let Some(width) = widest {
            entries.extend(read(&partials.join(width.to_string()), width)?);
        }
        break;
    }
    Ok(entries)
}

/// Writes the files of the log that holds `entries`. A file already there
/// with the same bytes is left alone, and one with other bytes stops the
/// write: nothing a log has published changes.
fn write_log(dir: &Path, entries: &[Vec<u8>]) -> Result<()> {
    for (path, bytes) in tlog::files(entries) {
        let file = dir.join(&path);
        match std::fs::read(&file) {
            Ok(have) if have == bytes => continue,
            Ok(_) => bail!(
                "{} is already there with other content; a log only grows",
                file.display()
            ),
            Err(_) => replace_file(&file, &bytes)?,
        }
    }
    Ok(())
}

fn print_log_key(key: &tlog::LogKey) {
    output::print_field(
        "Log public key (the `release_log` entry of a trusted keys file)",
        &key.vkey(),
    );
}

fn read_log_key(path: &Path) -> Result<tlog::LogSigner> {
    refuse_shared_key_file(path, "a release log key file")?;
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    tlog::LogSigner::from_secret_line(&text)
        .map_err(|e| anyhow!("{} is not a release log key file: {e}", path.display()))
}

fn hashes(list: &[String]) -> Result<Vec<tlog::Hash>> {
    list.iter()
        .map(|h| {
            hex::decode(h)
                .ok()
                .and_then(|b| b.try_into().ok())
                .context("a proof hash is not 32 bytes of hex")
        })
        .collect()
}

/// What `tenzro release log prove` writes and `verify --proof` reads.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LogProof {
    /// The signed checkpoint the proof is against, as the log serves it.
    checkpoint: String,
    /// The record's place in the log, from 0.
    index: u64,
    /// Base64 of the record as the log holds it.
    entry: String,
    /// The RFC 6962 audit path, hex.
    inclusion: Vec<String>,
    /// The RFC 6962 consistency proof from the checkpoint given to `--since`, hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    consistency: Option<Vec<String>>,
}

// `tenzro release log keygen`
#[derive(Debug, Parser)]
pub struct LogKeygenCmd {
    /// Write the signing key here: one line, owner-only. A key file is written once; an existing file is refused.
    #[arg(long)]
    out: PathBuf,
    /// The log's name, which is the first line of its checkpoints: a URL without the scheme, like `example.org/release-log`.
    #[arg(long)]
    origin: String,
}

impl LogKeygenCmd {
    fn execute(&self) -> Result<()> {
        if self.out.exists() {
            bail!("{} exists; a key file is written once", self.out.display());
        }
        let (signer, mut line) =
            tlog::LogSigner::generate(&self.origin).map_err(|e| anyhow!("{e}"))?;
        line.push('\n');
        crate::private_file::write_private(&self.out, line.as_bytes())
            .with_context(|| format!("write {}", self.out.display()))?;
        output::print_success(&format!(
            "Wrote the release log's signing key to {}",
            self.out.display()
        ));
        print_log_key(signer.key());
        Ok(())
    }
}

// `tenzro release log append`
#[derive(Debug, Parser)]
pub struct LogAppendCmd {
    /// The log directory: the folder published as `log/` in the update channel.
    #[arg(long)]
    log: PathBuf,
    /// The release, `major.minor.patch`.
    #[arg(long)]
    release: String,
    /// The source commit the release was built from: its full hex id.
    #[arg(long)]
    commit: String,
    /// The release's SHA256SUMS file.
    #[arg(long)]
    sha256sums: PathBuf,
    /// The release's targets.json, with all its signatures.
    #[arg(long)]
    targets: PathBuf,
    /// The release's libraries.json, when it has one.
    #[arg(long)]
    libraries: Option<PathBuf>,
}

impl LogAppendCmd {
    fn execute(&self) -> Result<()> {
        let payload_digest = |path: &PathBuf| -> Result<String> {
            let file = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
            manifest::payload_sha256(&file).map_err(|e| anyhow!("{}: {e}", path.display()))
        };
        let sums = std::fs::read(&self.sha256sums)
            .with_context(|| format!("read {}", self.sha256sums.display()))?;
        let record = tlog::ReleaseRecord::new(
            &self.release,
            &self.commit,
            hex::encode(Sha256::digest(&sums)),
            payload_digest(&self.targets)?,
            self.libraries.as_ref().map(payload_digest).transpose()?,
        )
        .map_err(|e| anyhow!("{e}"))?;
        let mut entries = read_log(&self.log)?;
        let entry = record.entry();
        if let Some(at) = entries.iter().position(|e| *e == entry) {
            bail!("this record is already in the log, as record {at}");
        }
        entries.push(entry);
        write_log(&self.log, &entries)?;
        output::print_success(&format!(
            "Added release {} as record {} of the log in {}",
            self.release,
            entries.len() - 1,
            self.log.display()
        ));
        println!(
            "Sign the new tree head: tenzro release log checkpoint --log {} --key <log key file>",
            self.log.display()
        );
        Ok(())
    }
}

// `tenzro release log checkpoint`
#[derive(Debug, Parser)]
pub struct LogCheckpointCmd {
    /// The log directory.
    #[arg(long)]
    log: PathBuf,
    /// The signing key file `tenzro release log keygen` wrote.
    #[arg(long)]
    key: PathBuf,
}

impl LogCheckpointCmd {
    fn execute(&self) -> Result<()> {
        let signer = read_log_key(&self.key)?;
        let entries = read_log(&self.log)?;
        if entries.is_empty() {
            bail!("{} holds no record yet", self.log.display());
        }
        let path = self.log.join("checkpoint");
        let seen = match std::fs::read(&path) {
            Ok(seen) => {
                tlog::open_checkpoint(&seen, signer.key())
                    .map_err(|e| anyhow!("{} is there already: {e}", path.display()))?;
                Some(seen)
            }
            Err(_) => None,
        };
        let note = signer.sign(&entries).map_err(|e| anyhow!("{e}"))?;
        // The check a machine makes, made before the checkpoint is published.
        let (cp, _) = tlog::audit(note.as_bytes(), signer.key(), &entries, seen.as_deref())
            .map_err(|e| anyhow!("{}: {e}", self.log.display()))?;
        replace_file(&path, note.as_bytes())?;
        output::print_success(&format!(
            "Signed the tree head of {} record(s): {}",
            cp.size,
            path.display()
        ));
        output::print_field("Tree head", &hex::encode(cp.root));
        print_log_key(signer.key());
        Ok(())
    }
}

// `tenzro release log prove`
#[derive(Debug, Parser)]
pub struct LogProveCmd {
    /// The log directory, with its signed checkpoint.
    #[arg(long)]
    log: PathBuf,
    /// The release to prove; its newest record under the checkpoint is taken.
    #[arg(long)]
    release: String,
    /// An older checkpoint of the log: the proof then also shows that log to be a prefix of this one.
    #[arg(long)]
    since: Option<PathBuf>,
    /// Write the proof here. Default: print it.
    #[arg(long)]
    out: Option<PathBuf>,
}

impl LogProveCmd {
    fn execute(&self) -> Result<()> {
        let entries = read_log(&self.log)?;
        let path = self.log.join("checkpoint");
        let note =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        let cp = tlog::Checkpoint::parse(&note).map_err(|e| anyhow!("{e}"))?;
        let Some(logged) = entries.get(..cp.size as usize) else {
            bail!(
                "{} holds fewer records than its checkpoint names",
                self.log.display()
            );
        };
        let leaves: Vec<tlog::Hash> = logged.iter().map(|e| tlog::leaf_hash(e)).collect();
        if tlog::tree_root(&leaves) != cp.root {
            bail!(
                "the records in {} are not the ones its checkpoint was signed for",
                self.log.display()
            );
        }
        let index = logged
            .iter()
            .rposition(|e| {
                tlog::ReleaseRecord::from_entry(e).is_ok_and(|r| r.release == self.release)
            })
            .with_context(|| {
                format!(
                    "release {} is not under the checkpoint of {}; append it and sign a checkpoint",
                    self.release,
                    self.log.display()
                )
            })?;
        let consistency = match &self.since {
            Some(since) => {
                let old = std::fs::read_to_string(since)
                    .with_context(|| format!("read {}", since.display()))?;
                let old = tlog::Checkpoint::parse(&old).map_err(|e| anyhow!("{e}"))?;
                if old.size == 0 || old.size > cp.size {
                    bail!(
                        "{} is a checkpoint of {} record(s) and the log's is of {}",
                        since.display(),
                        old.size,
                        cp.size
                    );
                }
                Some(
                    tlog::consistency_proof(&leaves, old.size as usize)
                        .iter()
                        .map(hex::encode)
                        .collect(),
                )
            }
            None => None,
        };
        let proof = LogProof {
            checkpoint: note,
            index: index as u64,
            entry: base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &logged[index],
            ),
            inclusion: tlog::inclusion_proof(&leaves, index)
                .iter()
                .map(hex::encode)
                .collect(),
            consistency,
        };
        let mut json = serde_json::to_vec_pretty(&proof)?;
        json.push(b'\n');
        match &self.out {
            Some(out) => {
                replace_file(out, &json)?;
                output::print_success(&format!(
                    "Wrote the proof that release {} is record {index} of the log to {}",
                    self.release,
                    out.display()
                ));
            }
            None => print!("{}", String::from_utf8_lossy(&json)),
        }
        Ok(())
    }
}

// `tenzro release log verify`
#[derive(Debug, Parser)]
pub struct LogVerifyCmd {
    /// The log's public key: the `release_log` entry of a trusted keys file, as `tenzro release log keygen` prints it.
    #[arg(long)]
    key: String,
    /// A log directory to check whole.
    #[arg(long, conflicts_with = "proof")]
    log: Option<PathBuf>,
    /// A proof file `tenzro release log prove` wrote.
    #[arg(long, required_unless_present = "log")]
    proof: Option<PathBuf>,
    /// An older checkpoint of the log, kept from an earlier look: the log must be an extension of it.
    #[arg(long)]
    since: Option<PathBuf>,
}

impl LogVerifyCmd {
    fn execute(&self) -> Result<()> {
        let key = tlog::LogKey::parse(&self.key).map_err(|e| anyhow!("--key: {e}"))?;
        let since = match &self.since {
            Some(p) => Some(std::fs::read(p).with_context(|| format!("read {}", p.display()))?),
            None => None,
        };
        if let Some(seen) = &since {
            tlog::open_checkpoint(seen, &key).map_err(|e| anyhow!("--since: {e}"))?;
        }
        if let Some(dir) = &self.log {
            let path = dir.join("checkpoint");
            let note = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
            let size = tlog::open_checkpoint(&note, &key)
                .map_err(|e| anyhow!("{e}"))?
                .size;
            let entries = read_log(dir)?;
            let Some(logged) = entries.get(..size as usize) else {
                bail!(
                    "{} holds fewer records than its checkpoint names",
                    dir.display()
                );
            };
            let (cp, records) = tlog::audit(&note, &key, logged, since.as_deref())
                .map_err(|e| anyhow!("{}: {e}", dir.display()))?;
            for (tile, bytes) in tlog::files(logged) {
                if std::fs::read(dir.join(&tile)).ok().as_deref() != Some(bytes.as_slice()) {
                    bail!(
                        "{} is missing from {} or is not the tile of the checkpointed records",
                        tile,
                        dir.display()
                    );
                }
            }
            output::print_success(&format!(
                "The log {} holds {} record(s) under a checkpoint its key signed",
                cp.origin, cp.size
            ));
            for r in &records {
                output::print_field(
                    &format!("Release {}", r.release),
                    &format!("commit {}, targets {}", r.commit, r.targets_sha256),
                );
            }
            return Ok(());
        }
        let Some(path) = &self.proof else {
            bail!("give --log or --proof");
        };
        let file = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
        let proof: LogProof = serde_json::from_slice(&file)
            .with_context(|| format!("{} is not a release log proof", path.display()))?;
        let cp =
            tlog::open_checkpoint(proof.checkpoint.as_bytes(), &key).map_err(|e| anyhow!("{e}"))?;
        let entry =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &proof.entry)
                .context("the proof's record is not base64")?;
        let record = tlog::ReleaseRecord::from_entry(&entry)
            .map_err(|e| anyhow!("the proof's record is not a release record: {e}"))?;
        if !tlog::verify_inclusion(
            &tlog::leaf_hash(&entry),
            proof.index,
            cp.size,
            &hashes(&proof.inclusion)?,
            &cp.root,
        ) {
            bail!("the proof does not show the record to be in the log of its checkpoint");
        }
        if let Some(seen) = &since {
            let old = tlog::open_checkpoint(seen, &key).map_err(|e| anyhow!("--since: {e}"))?;
            let consistency = proof
                .consistency
                .as_ref()
                .context("the proof carries no consistency proof; make it with --since")?;
            if !tlog::verify_consistency(
                old.size,
                &old.root,
                cp.size,
                &cp.root,
                &hashes(consistency)?,
            ) {
                bail!(
                    "the proof does not show the log of --since to be a prefix of this one: the log was rewritten or forked"
                );
            }
        }
        output::print_success(&format!(
            "Release {} is record {} of the {} record(s) of the log {}",
            record.release, proof.index, cp.size, cp.origin
        ));
        output::print_field("Commit", &record.commit);
        output::print_field("SHA256SUMS digest", &record.sha256sums_sha256);
        output::print_field("targets digest", &record.targets_sha256);
        if let Some(l) = &record.libraries_sha256 {
            output::print_field("libraries digest", l);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tenzro_update_notice::Severity;
    use tenzro_update_notice::notice::LocalKey;
    use tenzro_update_notice::notice::fixture::{key, notice as sample};

    /// The release public key file of `k`: its ML-DSA-65 key as hex.
    fn write_pub(dir: &Path, k: &LocalKey) -> PathBuf {
        let p = dir.join("test.pub");
        std::fs::write(&p, hex::encode(k.public_key())).unwrap();
        p
    }

    fn template(dir: &Path) -> PathBuf {
        let now = now_ms();
        let mut n = sample("9.9.9", Severity::RequiredByEpoch { epoch: 12 });
        n.released_ms = now - 1000;
        n.issued_ms = 0;
        n.expires_ms = 0;
        let p = dir.join("notice.json");
        std::fs::write(&p, serde_json::to_vec_pretty(&n).unwrap()).unwrap();
        p
    }

    fn sign_args(dir: &Path) -> SignCmd {
        SignCmd {
            notice: Some(template(dir)),
            out: Some(dir.join("signed.json")),
            test_key: None,
            prepare: None,
            finish: None,
            signature: None,
            public_key: None,
            artifacts: Vec::new(),
        }
    }

    #[test]
    fn the_signing_run_states_the_digests_of_the_files_the_release_ships() {
        let d = tempfile::tempdir().unwrap();
        let node = d.path().join("tenzro-node");
        std::fs::write(&node, b"the node binary").unwrap();
        let bundle = d.path().join("console");
        std::fs::create_dir_all(bundle.join("lib")).unwrap();
        std::fs::write(bundle.join("cli.js"), b"1").unwrap();
        std::fs::write(bundle.join("lib/a.js"), b"2").unwrap();
        let work = d.path().join("work");
        let with = |artifacts: Vec<String>| SignCmd {
            prepare: Some(work.clone()),
            artifacts,
            ..sign_args(d.path())
        };
        with(vec![
            format!("x86_64-linux:tenzro-node={}", node.display()),
            format!("any:tenzro-tui={}", bundle.display()),
        ])
        .execute()
        .unwrap();
        let n: Notice =
            serde_json::from_slice(&std::fs::read(work.join("payload.json")).unwrap()).unwrap();
        assert_eq!(
            n.artifact_digest("x86_64-linux", "tenzro-node"),
            Some(hex::encode(Sha256::digest(b"the node binary")).as_str())
        );
        assert_eq!(
            n.artifact_digest("aarch64-macos", "tenzro-tui"),
            Some(notice::bundle_digest(&bundle).unwrap().as_str())
        );
        // A name the notice does not know, a file that is not there and a
        // malformed entry each stop the run.
        for bad in [
            format!("x86_64-linux:installer={}", node.display()),
            format!("x86_64-linux:tenzro={}", d.path().join("missing").display()),
            "x86_64-linux:tenzro".to_string(),
            format!("tenzro={}", node.display()),
        ] {
            assert!(with(vec![bad.clone()]).execute().is_err(), "{bad}");
        }
    }

    #[test]
    fn sign_verify_publish_with_a_test_key() {
        let d = tempfile::tempdir().unwrap();
        let k = key(3);
        std::fs::write(d.path().join("k.seed"), k.seed_hex()).unwrap();
        let public = write_pub(d.path(), &k);
        SignCmd {
            test_key: Some(d.path().join("k.seed")),
            ..sign_args(d.path())
        }
        .execute()
        .unwrap();
        let signed = d.path().join("signed.json");
        VerifyCmd {
            signed: signed.clone(),
            public_key: public.clone(),
            channel: "stable".into(),
            running: "0.2.1".into(),
            now_ms: None,
        }
        .execute()
        .unwrap();
        // Another release key does not vouch for this key's notice, and a
        // P-256 key is no release key at all.
        let other_dir = tempfile::tempdir().unwrap();
        let other = write_pub(other_dir.path(), &key(9));
        assert!(verify_file(&signed, &other, "stable", "0.2.1", now_ms()).is_err());
        let p256_key = other_dir.path().join("p256.pub");
        std::fs::write(&p256_key, hex::encode([4u8; 65])).unwrap();
        assert!(verify_file(&signed, &p256_key, "stable", "0.2.1", now_ms()).is_err());
        let dist = d.path().join("dist");
        PublishCmd {
            signed: signed.clone(),
            dir: dist.clone(),
            public_key: public.clone(),
            channel: "stable".into(),
        }
        .execute()
        .unwrap();
        assert_eq!(
            std::fs::read(dist.join("notice.json")).unwrap(),
            std::fs::read(&signed).unwrap()
        );
    }

    #[test]
    fn a_tampered_notice_is_not_published_and_an_older_one_does_not_replace_a_newer() {
        let d = tempfile::tempdir().unwrap();
        let k = key(3);
        std::fs::write(d.path().join("k.seed"), k.seed_hex()).unwrap();
        let public = write_pub(d.path(), &k);
        SignCmd {
            test_key: Some(d.path().join("k.seed")),
            ..sign_args(d.path())
        }
        .execute()
        .unwrap();
        let signed = d.path().join("signed.json");
        let mut text = std::fs::read_to_string(&signed).unwrap();
        text = text.replacen("\"payload\": \"", "\"payload\": \"A", 1);
        let tampered = d.path().join("tampered.json");
        std::fs::write(&tampered, text).unwrap();
        let dist = d.path().join("dist");
        assert!(
            PublishCmd {
                signed: tampered,
                dir: dist.clone(),
                public_key: public.clone(),
                channel: "stable".into()
            }
            .execute()
            .is_err()
        );
        assert!(!dist.join("notice.json").exists());
        // Publish 9.9.9, then try 9.9.8.
        PublishCmd {
            signed,
            dir: dist.clone(),
            public_key: public.clone(),
            channel: "stable".into(),
        }
        .execute()
        .unwrap();
        let mut older = sample("9.9.8", Severity::Normal);
        older.issued_ms = now_ms() - 10;
        older.expires_ms = now_ms() + 86_400_000;
        std::fs::write(
            d.path().join("older.json"),
            serde_json::to_vec(&older).unwrap(),
        )
        .unwrap();
        SignCmd {
            notice: Some(d.path().join("older.json")),
            out: Some(d.path().join("older.signed.json")),
            test_key: Some(d.path().join("k.seed")),
            ..sign_args(d.path())
        }
        .execute()
        .unwrap();
        let err = PublishCmd {
            signed: d.path().join("older.signed.json"),
            dir: dist,
            public_key: public,
            channel: "stable".into(),
        }
        .execute()
        .unwrap_err();
        assert!(err.to_string().contains("not replacing"), "{err}");
    }

    #[test]
    fn the_release_signing_run_prepares_the_bytes_and_a_signature_made_elsewhere_finishes_them() {
        let d = tempfile::tempdir().unwrap();
        let k = key(4);
        let public = write_pub(d.path(), &k);
        let work = d.path().join("work");
        SignCmd {
            prepare: Some(work.clone()),
            ..sign_args(d.path())
        }
        .execute()
        .unwrap();
        // The release signing run signs notice.msg; here a test key stands in for the TPM.
        let msg = std::fs::read(work.join("notice.msg")).unwrap();
        let sig = k
            .signing_key()
            .sign(tenzro_update_notice::notice::ML_DSA_CONTEXT, &msg);
        std::fs::write(d.path().join("sig.hex"), hex::encode(sig)).unwrap();
        SignCmd {
            notice: None,
            finish: Some(work),
            signature: Some(d.path().join("sig.hex")),
            public_key: Some(public.clone()),
            ..sign_args(d.path())
        }
        .execute()
        .unwrap();
        verify_file(
            &d.path().join("signed.json"),
            &public,
            "stable",
            "0.2.1",
            now_ms(),
        )
        .unwrap();
        // A P-256 signature over the same bytes finishes nothing.
        std::fs::write(d.path().join("p256.sig"), hex::encode([7u8; 64])).unwrap();
        let p256_signed = SignCmd {
            notice: None,
            finish: Some(d.path().join("work")),
            signature: Some(d.path().join("p256.sig")),
            public_key: Some(public.clone()),
            ..sign_args(d.path())
        };
        assert!(p256_signed.execute().is_err());
        // A signature from another key is refused at finish time.
        let other = write_pub(&d.path().join("."), &key(5));
        let again = SignCmd {
            notice: None,
            finish: Some(d.path().join("work")),
            signature: Some(d.path().join("sig.hex")),
            public_key: Some(other),
            ..sign_args(d.path())
        };
        assert!(again.execute().is_err());
    }

    /// The release tool's side against the updater's: each `keygen` writes
    /// an owner-only key file once, the `sign` commands add those keys'
    /// signatures to the unsigned documents the channel tool builds, and an
    /// updater whose trusted keys file lists the public keys as `keygen`
    /// prints them takes the release once every signature is there, and
    /// refuses it before.
    #[test]
    fn the_release_key_files_sign_what_the_updater_then_verifies() {
        use crate::commands::update::manifest::fixture::{
            NOW, envelope, good_libraries, good_targets, local, timestamp_for, verified_targets,
        };
        use crate::commands::update::manifest::{Reject, TrustRoot, verify, verify_libraries};

        let dir = tempfile::tempdir().unwrap();
        let ml_path = dir.path().join("release-ml-dsa.key");
        let slh_path = dir.path().join("release-slh-dsa.key");
        let ts_path = dir.path().join("timestamp-ml-dsa.key");
        for path in [&ml_path, &ts_path] {
            let keygen = MlDsaKeygenCmd { out: path.clone() };
            keygen.execute().unwrap();
            let written = std::fs::read_to_string(path).unwrap();
            assert!(keygen.execute().is_err(), "a key file is written once");
            assert_eq!(std::fs::read_to_string(path).unwrap(), written);
        }
        let keygen = SlhDsaKeygenCmd {
            out: slh_path.clone(),
        };
        keygen.execute().unwrap();
        #[cfg(unix)]
        for path in [&ml_path, &slh_path, &ts_path] {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let written = std::fs::read_to_string(&slh_path).unwrap();
        assert!(keygen.execute().is_err(), "a key file is written once");
        assert_eq!(std::fs::read_to_string(&slh_path).unwrap(), written);

        let public = |path: &Path| hex::encode(read_ml_dsa_key(path).unwrap().verifying_key_bytes());
        let root = TrustRoot::from_json(
            serde_json::json!({
                "targets_ml_dsa": [public(&ml_path)],
                "targets_slh_dsa": [slh_dsa_trusted_entry(&read_slh_dsa_key(&slh_path).unwrap())],
                "timestamp_ml_dsa": [public(&ts_path)],
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();

        let ml_dsa = |doc: ReleaseDocument, key: &Path, file: &Path, out: Option<PathBuf>| {
            MlDsaSignCmd {
                file: file.to_path_buf(),
                key: key.to_path_buf(),
                doc,
                out,
            }
            .execute()
        };
        let slh_dsa = |doc: ReleaseDocument, file: &Path, out: Option<PathBuf>| {
            SlhDsaSignCmd {
                file: file.to_path_buf(),
                key: slh_path.clone(),
                doc,
                out,
            }
            .execute()
        };
        let read = |p: &Path| std::fs::read(p).unwrap();

        // The channel tool's documents carry no signature.
        let t = good_targets();
        let targets_path = dir.path().join("targets.json");
        let timestamp_path = dir.path().join("timestamp.json");
        std::fs::write(
            &targets_path,
            envelope(&serde_json::to_vec(&t).unwrap(), Vec::new()),
        )
        .unwrap();
        let served = || {
            let file = read(&targets_path);
            let ts = timestamp_for(&t, &file, 11, NOW - 3_600_000, 24 * 3_600_000);
            std::fs::write(
                &timestamp_path,
                envelope(&serde_json::to_vec(&ts).unwrap(), Vec::new()),
            )
            .unwrap();
            ml_dsa(ReleaseDocument::Timestamp, &ts_path, &timestamp_path, None).unwrap();
            verify(&read(&timestamp_path), &file, &root, &local(), NOW)
        };
        assert!(matches!(
            served(),
            Err(Reject::TooFewMlDsaSignatures {
                document: "targets",
                valid: 0,
                ..
            })
        ));
        // Named as the wrong document: refused, unchanged.
        let unsigned = read(&targets_path);
        assert!(ml_dsa(ReleaseDocument::Libraries, &ml_path, &targets_path, None).is_err());
        assert!(slh_dsa(ReleaseDocument::Libraries, &targets_path, None).is_err());
        assert_eq!(read(&targets_path), unsigned);

        ml_dsa(ReleaseDocument::Targets, &ml_path, &targets_path, None).unwrap();
        assert!(matches!(
            served(),
            Err(Reject::TooFewSlhDsaSignatures {
                document: "targets",
                valid: 0,
                ..
            })
        ));
        slh_dsa(ReleaseDocument::Targets, &targets_path, None).unwrap();
        assert_eq!(served().unwrap().targets, t);
        assert!(
            slh_dsa(ReleaseDocument::Targets, &targets_path, None).is_err(),
            "one signature by a key"
        );
        assert!(
            ml_dsa(ReleaseDocument::Targets, &ml_path, &targets_path, None).is_err(),
            "one signature by a key"
        );
        // A timestamp takes ML-DSA-65 alone, and the release key is not its key.
        assert!(slh_dsa(ReleaseDocument::Timestamp, &timestamp_path, None).is_err());
        let file = read(&targets_path);
        let ts = timestamp_for(&t, &file, 11, NOW - 3_600_000, 24 * 3_600_000);
        std::fs::write(
            &timestamp_path,
            envelope(&serde_json::to_vec(&ts).unwrap(), Vec::new()),
        )
        .unwrap();
        ml_dsa(ReleaseDocument::Timestamp, &ml_path, &timestamp_path, None).unwrap();
        assert!(matches!(
            verify(&read(&timestamp_path), &file, &root, &local(), NOW),
            Err(Reject::TooFewMlDsaSignatures {
                document: "timestamp",
                ..
            })
        ));

        // The SLH-DSA signature first and the ML-DSA-65 one after is the same document.
        let libraries_path = dir.path().join("libraries.json");
        let signed_path = dir.path().join("libraries.signed.json");
        std::fs::write(
            &libraries_path,
            envelope(&serde_json::to_vec(&good_libraries()).unwrap(), Vec::new()),
        )
        .unwrap();
        slh_dsa(
            ReleaseDocument::Libraries,
            &libraries_path,
            Some(signed_path.clone()),
        )
        .unwrap();
        assert!(matches!(
            verify_libraries(&read(&signed_path), &root, &verified_targets()),
            Err(Reject::TooFewMlDsaSignatures {
                document: "libraries",
                ..
            })
        ));
        ml_dsa(ReleaseDocument::Libraries, &ml_path, &signed_path, None).unwrap();
        verify_libraries(&read(&signed_path), &root, &verified_targets()).unwrap();
        assert!(verify_libraries(&read(&libraries_path), &root, &verified_targets()).is_err());

        // A key file others can read is refused.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&ml_path, &slh_path] {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            assert!(slh_dsa(ReleaseDocument::Libraries, &libraries_path, None).is_err());
            assert!(ml_dsa(ReleaseDocument::Libraries, &ml_path, &libraries_path, None).is_err());
        }
    }

    /// The release holder's side of the release log, from its files: a key
    /// file written once, records appended, the tree head signed, a proof
    /// made and checked without the log, and the whole directory checked the
    /// way a mirror or an auditor checks it.
    #[test]
    fn a_release_log_is_built_signed_proved_and_checked_from_its_files() {
        use crate::commands::update::manifest::fixture::{Key, good_targets};

        let d = tempfile::tempdir().unwrap();
        let at = |name: &str| d.path().join(name);
        let (log, key_path) = (at("log"), at("log.key"));
        let keygen = |out: &Path| LogKeygenCmd {
            out: out.to_path_buf(),
            origin: "example.org/release-log".into(),
        };
        keygen(&key_path).execute().unwrap();
        assert!(
            keygen(&key_path).execute().is_err(),
            "a key file is written once"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let vkey = read_log_key(&key_path).unwrap().key().vkey();
        assert!(vkey.starts_with("example.org/release-log+"));

        std::fs::write(
            at("SHA256SUMS"),
            b"00  tenzro-node-linux-x86_64-cpu.tar.gz\n",
        )
        .unwrap();
        let append = |release: &str, version: u64| {
            let mut t = good_targets();
            t.release = release.into();
            t.version = version;
            std::fs::write(at("targets.json"), Key::new(1).sign_targets(&t)).unwrap();
            LogAppendCmd {
                log: log.clone(),
                release: release.into(),
                commit: "0123456789abcdef0123456789abcdef01234567".into(),
                sha256sums: at("SHA256SUMS"),
                targets: at("targets.json"),
                libraries: None,
            }
            .execute()
        };
        let checkpoint = || {
            LogCheckpointCmd {
                log: log.clone(),
                key: key_path.clone(),
            }
            .execute()
        };
        let prove = |release: &str, since: Option<PathBuf>| {
            LogProveCmd {
                log: log.clone(),
                release: release.into(),
                since,
                out: Some(at("proof.json")),
            }
            .execute()
        };
        let verify = |key: &str, whole: bool, since: Option<PathBuf>| {
            LogVerifyCmd {
                key: key.into(),
                log: whole.then(|| log.clone()),
                proof: (!whole).then(|| at("proof.json")),
                since,
            }
            .execute()
        };

        assert!(
            checkpoint().is_err(),
            "an empty log has no tree head to sign"
        );
        append("0.2.1", 3).unwrap();
        append("0.2.2", 4).unwrap();
        assert!(append("0.2.2", 4).is_err(), "a record is logged once");
        checkpoint().unwrap();
        assert!(log.join("tile/entries/000.p/2").is_file() && log.join("tile/0/000.p/2").is_file());
        verify(&vkey, true, None).unwrap();
        std::fs::copy(log.join("checkpoint"), at("first-checkpoint")).unwrap();

        // A record that no checkpoint covers yet cannot be proved.
        append("0.2.3", 5).unwrap();
        assert!(prove("0.2.3", None).is_err());
        checkpoint().unwrap();
        prove("0.2.3", Some(at("first-checkpoint"))).unwrap();
        // The proof stands without the log, and shows the first log to be a prefix of this one.
        verify(&vkey, false, None).unwrap();
        verify(&vkey, false, Some(at("first-checkpoint"))).unwrap();
        verify(&vkey, true, Some(at("first-checkpoint"))).unwrap();

        // Another log key, even one of the same name, opens nothing.
        keygen(&at("other.key")).execute().unwrap();
        let other = read_log_key(&at("other.key")).unwrap().key().vkey();
        assert!(verify(&other, true, None).is_err());
        assert!(verify(&other, false, None).is_err());

        // A proof for another place in the log, or without the consistency part asked for, is refused.
        let good = std::fs::read_to_string(at("proof.json")).unwrap();
        std::fs::write(
            at("proof.json"),
            good.replace("\"index\": 2", "\"index\": 1"),
        )
        .unwrap();
        assert!(verify(&vkey, false, None).is_err());
        prove("0.2.3", None).unwrap();
        assert!(verify(&vkey, false, Some(at("first-checkpoint"))).is_err());

        // A record changed on disk: the directory no longer checks, and no new checkpoint is signed over it.
        let bundle = log.join("tile/entries/000.p/3");
        let mut bytes = std::fs::read(&bundle).unwrap();
        let last = bytes.len() - 3;
        bytes[last] ^= 1;
        std::fs::write(&bundle, bytes).unwrap();
        assert!(verify(&vkey, true, None).is_err());
        assert!(checkpoint().is_err());
    }
}
