//! Compact checkpoint certificates.
//!
//! A checkpoint certificate carries one ML-DSA session signature per signer.
//! Its compact form replaces the quorum's signatures with one STARK over the
//! committee's session keys (see [`tenzro_cert_stark`]); the proof is all
//! that stands for them. The session keys of a compact certificate are of
//! one scheme, ML-DSA-65 or ML-DSA-87, and the encoded proof names it.
//!
//! The proof has one slot per committee member, in index order. A slot holds
//! the ML-DSA key of a session certificate of that member from the epoch's
//! bundle ([`SessionBook`]): the one the member signed with, or, for a member
//! that did not sign, the one it was last certified with. A member with no
//! session certificate fills its slot with a key nobody holds.

use std::collections::VecDeque;
use std::sync::Arc;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tenzro_cert_stark::{CompactProof, Epoch as ProofSetup, Scheme as ProofScheme};

use tenzro_finality::checkpoint::{CHECKPOINT_VOTE_DOMAIN, CertificateContext, Checkpoint};
use tenzro_finality::committee::{SeatSet, ValidatorIndex};
use tenzro_finality::key::{SignatureScheme, message_representative_for};
use tenzro_finality::session::SessionBook;
use tenzro_finality::{Digest, FinalityError, Result};

/// A checkpoint certificate whose ML-DSA signatures one STARK stands in for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactCertificate {
    /// The checkpoint.
    pub checkpoint: Checkpoint,
    /// Per committee member: the session certificate whose key fills its
    /// slot of the proof, if any.
    pub slots: Vec<Option<Digest>>,
    /// The scheme, the per-slot claims and the STARK
    /// ([`tenzro_cert_stark::CompactProof::encode`]); its first byte names
    /// the scheme of the slot keys. A slot with a claim is a signer.
    pub proof: Vec<u8>,
}

/// The proof system's name for `scheme`.
fn proof_scheme(scheme: SignatureScheme) -> ProofScheme {
    match scheme {
        SignatureScheme::MlDsa65 => ProofScheme::MlDsa65,
        SignatureScheme::MlDsa87 => ProofScheme::MlDsa87,
    }
}

/// The ML-DSA message a session vote signature of `scheme` covers for
/// `checkpoint`.
pub fn message_prime(checkpoint: &Checkpoint, scheme: SignatureScheme) -> Vec<u8> {
    let representative =
        message_representative_for(scheme, CHECKPOINT_VOTE_DOMAIN, &checkpoint.digest())
            .expect("vote domain fits a context");
    tenzro_cert_stark::message_prime(&representative, scheme.label()).expect("context fits")
}

/// Proof set-ups by their slot keys, the most recent few. Setting up is the
/// costly part of both proving and verifying, and slot keys change only
/// when a validator restarts.
#[derive(Default)]
pub struct ProofSetups {
    recent: Mutex<VecDeque<(Digest, Arc<ProofSetup>)>>,
    built: std::sync::atomic::AtomicU64,
}

/// Set-ups [`ProofSetups`] keeps: the current slot keys and the ones before
/// a validator's restart changed them. Each holds about 110 MB for a
/// committee of 7.
const SETUPS_KEPT: usize = 2;

impl ProofSetups {
    /// No set-ups yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many set-ups have been made.
    pub fn built(&self) -> u64 {
        self.built.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The set-up for the bare slot keys `keys` of `scheme`, made on first
    /// use.
    pub fn get(
        &self,
        scheme: SignatureScheme,
        keys: &[Option<Vec<u8>>],
    ) -> Result<Arc<ProofSetup>> {
        let mut h = blake3::Hasher::new();
        h.update(b"tenzro/consensus/compact-slot-keys");
        h.update(&[scheme.id()]);
        for k in keys {
            match k {
                None => h.update(&[0]),
                Some(k) => h.update(&[1]).update(k),
            };
        }
        let id: Digest = h.finalize().into();
        if let Some((_, s)) = self.recent.lock().iter().find(|(d, _)| *d == id) {
            return Ok(s.clone());
        }
        let slots: Vec<Option<&[u8]>> = keys.iter().map(|k| k.as_deref()).collect();
        let setup = Arc::new(
            ProofSetup::new(proof_scheme(scheme), &slots).ok_or_else(|| {
                FinalityError::InvalidCertificate("a session key does not decode".into())
            })?,
        );
        self.built
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut recent = self.recent.lock();
        recent.push_front((id, setup.clone()));
        recent.truncate(SETUPS_KEPT);
        Ok(setup)
    }
}

/// The scheme of the slot keys and the bare session ML-DSA key of each
/// slot, from `slots` and the book. Every slot key is of one scheme; a
/// committee whose session keys mix schemes has no compact form.
pub fn slot_keys(
    slots: &[Option<Digest>],
    sessions: &SessionBook,
) -> Result<(SignatureScheme, Vec<Option<Vec<u8>>>)> {
    let mut scheme = None;
    let keys = slots
        .iter()
        .enumerate()
        .map(|(i, d)| match d {
            None => Ok(None),
            Some(d) => match sessions.get(d) {
                Some((holder, cert)) if holder as usize == i => {
                    let Some((s, bare)) =
                        SignatureScheme::split_public_key(&cert.session_key.ml_dsa)
                    else {
                        return Err(FinalityError::InvalidCertificate(
                            "a session key names no scheme".into(),
                        ));
                    };
                    if *scheme.get_or_insert(s) != s {
                        return Err(FinalityError::InvalidCertificate(
                            "a compact certificate's session keys are of one scheme".into(),
                        ));
                    }
                    Ok(Some(bare.to_vec()))
                }
                Some(_) => Err(FinalityError::InvalidCertificate(
                    "a slot holds another validator's session key".into(),
                )),
                None => Err(FinalityError::InvalidCertificate(
                    "a slot's session certificate is not in the epoch's bundle".into(),
                )),
            },
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((scheme.unwrap_or_default(), keys))
}

impl CompactCertificate {
    /// Checks the compact certificate: chain, genesis and epoch match; every
    /// slot's session certificate is in the epoch's bundle and certifies the
    /// member of that slot; the slot keys are of the scheme the proof names;
    /// the members with a claim carry a quorum of seats; and the STARK
    /// proves an ML-DSA signature by each of those members' session keys
    /// over the checkpoint.
    pub fn verify(&self, ctx: &CertificateContext<'_>, setups: &ProofSetups) -> Result<()> {
        let bad = |why: &str| Err(FinalityError::InvalidCertificate(why.to_string()));
        let cp = &self.checkpoint;
        if cp.chain_id != ctx.chain_id || &cp.genesis_hash != ctx.genesis_hash {
            return bad("compact certificate is for another chain");
        }
        if cp.epoch != ctx.committee.epoch || cp.epoch != ctx.sessions.epoch() {
            return bad("compact certificate is for another epoch's committee");
        }
        if !cp.well_formed() {
            return bad("checkpoint's height range or state height is malformed");
        }
        let size = ctx.committee.size();
        if self.slots.len() != size {
            return bad("compact certificate does not have one slot per member");
        }
        let Some(proof) = CompactProof::decode(&self.proof) else {
            return bad("compact proof does not decode");
        };
        let claimed = proof.claimed();
        if claimed.len() != size {
            return bad("compact proof does not have one claim slot per member");
        }
        // A non-signer's slot is its latest session key, as the prover sets
        // it: the sender cannot choose slot keys to force fresh set-ups.
        if claimed
            .iter()
            .enumerate()
            .any(|(i, c)| !c && self.slots[i] != ctx.sessions.latest(i as ValidatorIndex))
        {
            return bad("a non-signer's slot is not its latest session key");
        }
        let (scheme, keys) = slot_keys(&self.slots, ctx.sessions)?;
        if proof_scheme(scheme) != proof.scheme() {
            return bad("the proof names another scheme than its slot keys");
        }
        let mut seats = SeatSet::new();
        for (i, claim) in claimed.iter().enumerate() {
            if !claim {
                continue;
            }
            if self.slots[i].is_none() {
                return bad("a signer's slot lacks its session certificate");
            }
            seats.insert(
                i as ValidatorIndex,
                ctx.committee.seats(i as ValidatorIndex),
            );
        }
        if seats.weight() < ctx.committee.quorum() {
            return bad("signers carry less than a quorum of seats");
        }
        let setup = setups.get(scheme, &keys)?;
        if !setup.verify(&message_prime(cp, scheme), &proof) {
            return bad("the STARK does not prove the signers' ML-DSA signatures");
        }
        Ok(())
    }

    /// The members whose signatures the certificate's proof claims: none
    /// when the proof does not decode.
    pub fn signers(&self) -> Vec<ValidatorIndex> {
        CompactProof::decode(&self.proof)
            .map(|proof| {
                proof
                    .claimed()
                    .iter()
                    .enumerate()
                    .filter(|(_, claim)| **claim)
                    .map(|(i, _)| i as ValidatorIndex)
                    .collect()
            })
            .unwrap_or_default()
    }
}
