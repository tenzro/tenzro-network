//! Ephemeral session keys authenticated by a hardware-held ML-DSA-65 key.
//!
//! A hardware key signs slowly and cannot sign for every message of a busy
//! exchange. So two parties run one handshake, the hardware-held ML-DSA-65
//! key signs it, and both derive a symmetric session key from it. The
//! session key:
//!
//! - is derived from an ephemeral X25519 agreement and an ephemeral
//!   ML-KEM-768 encapsulation together, so it exists only for this handshake,
//!   is unrelated to the hardware key itself, and stays secret while either
//!   of the two holds;
//! - lives only in memory ([`SessionKey`] has no serialization and zeroizes on
//!   drop) and expires at the time the hardware key signed;
//! - is bound to the purpose, every ephemeral value and the initiator's
//!   nonce, all of which the hardware key signed, so it cannot be moved to
//!   another purpose or replayed into another handshake.
//!
//! The responder holds the hardware key:
//!
//! ```text
//! let (initiator, offer) = session::Initiator::new()?;           // peer
//! let (reply, key_r) = session::respond(&*signer, &offer, "rpc", expires_at)?; // hardware holder
//! let key_i = initiator.complete(&reply, &expected_ml_dsa_key, "rpc", now)?; // peer
//! assert_eq!(key_i.expose(), key_r.expose());
//! ```

use sha2::{Digest, Sha256};
use tenzro_crypto::ml_kem768::{
    EphemeralKem, ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN, encapsulate,
};
use tenzro_crypto::pq::{ML_DSA_65_SIG_LEN, ML_DSA_65_VK_LEN, ml_dsa_verify};
use tenzro_types::signature_scheme::SignatureScheme;
use zeroize::Zeroizing;

use crate::signer::HardwareMlDsaSigner;
use crate::{DeviceKeyError, Result};

const TRANSCRIPT_DOMAIN: &[u8] = b"tenzro/hardware-session/v2\0";
const KEY_INFO: &[u8] = b"tenzro/hardware-session/v2/key";

/// The FIPS 204 context the hardware key signs a handshake under.
pub const SESSION_CONTEXT: &[u8] = b"tenzro/hardware-session";

fn err(msg: impl Into<String>) -> DeviceKeyError {
    DeviceKeyError::Enclave(msg.into())
}

fn random_32() -> Result<Zeroizing<[u8; 32]>> {
    use rand::RngCore;
    let mut n = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng
        .try_fill_bytes(n.as_mut())
        .map_err(|e| err(format!("OS RNG: {e}")))?;
    Ok(n)
}

fn x25519_secret() -> Result<x25519_dalek::StaticSecret> {
    Ok(x25519_dalek::StaticSecret::from(*random_32()?))
}

/// The X25519 half of the agreement. A peer key of low order contributes
/// nothing to the secret and is refused.
fn x25519_agree(
    secret: &x25519_dalek::StaticSecret,
    peer: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(*peer));
    if !shared.was_contributory() {
        return Err(err("the peer's X25519 key is of low order"));
    }
    Ok(Zeroizing::new(shared.to_bytes()))
}

/// What the initiator sends: its ephemeral public keys and a fresh nonce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeOffer {
    pub x25519_public: [u8; 32],
    /// The ephemeral ML-KEM-768 encapsulation key (1184 bytes).
    pub ml_kem_public: Vec<u8>,
    pub nonce: [u8; 32],
}

/// The responder's reply, signed by its hardware-held ML-DSA-65 key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedHandshake {
    /// The responder's ML-DSA-65 verifying key (1952 bytes).
    pub ml_dsa_public: Vec<u8>,
    pub x25519_public: [u8; 32],
    /// The ML-KEM-768 ciphertext to the initiator's key (1088 bytes).
    pub ml_kem_ciphertext: Vec<u8>,
    /// Unix seconds after which the session key must not be used.
    pub expires_at: u64,
    /// ML-DSA-65 signature over [`transcript_digest`] under
    /// [`SESSION_CONTEXT`] (3309 bytes).
    pub signature: Vec<u8>,
}

/// A session key. Memory only: it cannot be serialized and is wiped on drop.
pub struct SessionKey {
    key: Zeroizing<[u8; 32]>,
    expires_at: u64,
}

impl SessionKey {
    /// The key bytes, for keying an AEAD or MAC. Do not persist them.
    pub fn expose(&self) -> &[u8; 32] {
        &self.key
    }

    /// Whether the session is still valid at `now` (Unix seconds).
    pub fn is_valid_at(&self, now: u64) -> bool {
        now <= self.expires_at
    }
}

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionKey")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// The digest the hardware key signs.
pub fn transcript_digest(
    purpose: &str,
    offer: &HandshakeOffer,
    responder_x25519: &[u8; 32],
    ml_kem_ciphertext: &[u8],
    ml_dsa_public: &[u8],
    expires_at: u64,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(TRANSCRIPT_DOMAIN);
    for field in [
        purpose.as_bytes(),
        &offer.x25519_public,
        &offer.ml_kem_public,
        &offer.nonce,
        responder_x25519,
        ml_kem_ciphertext,
        ml_dsa_public,
    ] {
        h.update((field.len() as u32).to_be_bytes());
        h.update(field);
    }
    h.update(expires_at.to_be_bytes());
    h.finalize().into()
}

fn derive(
    x25519_shared: &[u8; 32],
    ml_kem_shared: &[u8; 32],
    transcript: &[u8; 32],
    expires_at: u64,
) -> Result<SessionKey> {
    let mut shared = Zeroizing::new([0u8; 64]);
    shared[..32].copy_from_slice(x25519_shared);
    shared[32..].copy_from_slice(ml_kem_shared);
    let hk = hkdf::Hkdf::<Sha256>::new(Some(transcript), shared.as_ref());
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(KEY_INFO, key.as_mut())
        .map_err(|_| err("session key derivation failed"))?;
    Ok(SessionKey { key, expires_at })
}

/// The party without the hardware key, starting a handshake.
pub struct Initiator {
    x25519: x25519_dalek::StaticSecret,
    ml_kem: EphemeralKem,
    offer: HandshakeOffer,
}

impl Initiator {
    pub fn new() -> Result<(Self, HandshakeOffer)> {
        let x25519 = x25519_secret()?;
        let ml_kem = EphemeralKem::generate();
        let offer = HandshakeOffer {
            x25519_public: x25519_dalek::PublicKey::from(&x25519).to_bytes(),
            ml_kem_public: ml_kem.encapsulation_key().to_vec(),
            nonce: *random_32()?,
        };
        Ok((
            Self {
                x25519,
                ml_kem,
                offer: offer.clone(),
            },
            offer,
        ))
    }

    /// Check the reply is signed by `expected_ml_dsa_key` for `purpose` and
    /// this offer, is not expired at `now`, and derive the session key.
    pub fn complete(
        self,
        reply: &SignedHandshake,
        expected_ml_dsa_key: &[u8],
        purpose: &str,
        now: u64,
    ) -> Result<SessionKey> {
        if reply.ml_dsa_public.len() != ML_DSA_65_VK_LEN
            || reply.ml_dsa_public.as_slice() != expected_ml_dsa_key
        {
            return Err(err("the handshake is signed by a different hardware key"));
        }
        if now > reply.expires_at {
            return Err(err("the handshake has expired"));
        }
        if reply.ml_kem_ciphertext.len() != ML_KEM_768_CT_LEN
            || reply.signature.len() != ML_DSA_65_SIG_LEN
        {
            return Err(err("malformed handshake reply"));
        }
        let digest = transcript_digest(
            purpose,
            &self.offer,
            &reply.x25519_public,
            &reply.ml_kem_ciphertext,
            &reply.ml_dsa_public,
            reply.expires_at,
        );
        ml_dsa_verify(
            &reply.ml_dsa_public,
            SESSION_CONTEXT,
            &digest,
            &reply.signature,
        )
        .map_err(|_| err("the hardware signature over the handshake does not verify"))?;
        let x_shared = x25519_agree(&self.x25519, &reply.x25519_public)?;
        let k_shared = Zeroizing::new(
            self.ml_kem
                .decapsulate(&reply.ml_kem_ciphertext)
                .map_err(|e| err(format!("ML-KEM-768 decapsulation: {e}")))?,
        );
        derive(&x_shared, &k_shared, &digest, reply.expires_at)
    }
}

/// The hardware-key holder's side: sign the handshake with the ML-DSA-65 key
/// and derive the session key.
pub fn respond(
    signer: &dyn HardwareMlDsaSigner,
    offer: &HandshakeOffer,
    purpose: &str,
    expires_at: u64,
) -> Result<(SignedHandshake, SessionKey)> {
    if signer.scheme() != SignatureScheme::MlDsa65 {
        return Err(err("a session handshake is signed with ML-DSA-65"));
    }
    if offer.ml_kem_public.len() != ML_KEM_768_EK_LEN {
        return Err(err("malformed initiator ML-KEM-768 key"));
    }
    let secret = x25519_secret()?;
    let x25519_public = x25519_dalek::PublicKey::from(&secret).to_bytes();
    let x_shared = x25519_agree(&secret, &offer.x25519_public)?;
    let (ml_kem_ciphertext, k_shared) = encapsulate(&offer.ml_kem_public)
        .map_err(|e| err(format!("ML-KEM-768 encapsulation: {e}")))?;
    let k_shared = Zeroizing::new(k_shared);
    let ml_dsa_public = signer.verifying_key()?;
    let digest = transcript_digest(
        purpose,
        offer,
        &x25519_public,
        &ml_kem_ciphertext,
        &ml_dsa_public,
        expires_at,
    );
    let signature = signer.sign(SESSION_CONTEXT, &digest)?;
    let key = derive(&x_shared, &k_shared, &digest, expires_at)?;
    Ok((
        SignedHandshake {
            ml_dsa_public,
            x25519_public,
            ml_kem_ciphertext,
            expires_at,
            signature,
        },
        key,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::DerivedMlDsaSigner;

    fn signer(seed: u8) -> DerivedMlDsaSigner {
        DerivedMlDsaSigner::on_root(crate::derive::tests::enclave(seed), "tenzro/test/session")
    }

    #[test]
    fn both_sides_derive_the_same_key() {
        let hw = signer(1);
        let (initiator, offer) = Initiator::new().unwrap();
        let (reply, key_r) = respond(&hw, &offer, "rpc", 1_000).unwrap();
        assert_eq!(reply.signature.len(), ML_DSA_65_SIG_LEN);
        let key_i = initiator
            .complete(&reply, &hw.verifying_key().unwrap(), "rpc", 999)
            .unwrap();
        assert_eq!(key_i.expose(), key_r.expose());
        assert!(key_i.is_valid_at(1_000));
        assert!(!key_i.is_valid_at(1_001));
    }

    #[test]
    fn another_purpose_key_or_time_is_refused() {
        let hw = signer(1);
        let pk = hw.verifying_key().unwrap();

        let (initiator, offer) = Initiator::new().unwrap();
        let (reply, _) = respond(&hw, &offer, "rpc", 1_000).unwrap();
        assert!(initiator.complete(&reply, &pk, "gossip", 999).is_err());

        let (initiator, offer) = Initiator::new().unwrap();
        let (reply, _) = respond(&hw, &offer, "rpc", 1_000).unwrap();
        let other = signer(2).verifying_key().unwrap();
        assert!(initiator.complete(&reply, &other, "rpc", 999).is_err());

        let (initiator, offer) = Initiator::new().unwrap();
        let (reply, _) = respond(&hw, &offer, "rpc", 1_000).unwrap();
        assert!(initiator.complete(&reply, &pk, "rpc", 1_001).is_err());
    }

    #[test]
    fn a_reply_to_another_offer_or_a_tampered_reply_is_refused() {
        let hw = signer(1);
        let pk = hw.verifying_key().unwrap();

        let (initiator, _) = Initiator::new().unwrap();
        let (_, other_offer) = Initiator::new().unwrap();
        let (reply, _) = respond(&hw, &other_offer, "rpc", 1_000).unwrap();
        assert!(initiator.complete(&reply, &pk, "rpc", 999).is_err());

        let (initiator, offer) = Initiator::new().unwrap();
        let (mut reply, _) = respond(&hw, &offer, "rpc", 1_000).unwrap();
        reply.expires_at += 1;
        assert!(initiator.complete(&reply, &pk, "rpc", 999).is_err());

        let (initiator, offer) = Initiator::new().unwrap();
        let (mut reply, _) = respond(&hw, &offer, "rpc", 1_000).unwrap();
        reply.ml_kem_ciphertext[0] ^= 1;
        assert!(initiator.complete(&reply, &pk, "rpc", 999).is_err());
    }

    /// A P-256 signature in place of the ML-DSA-65 one authenticates nothing.
    #[test]
    fn a_classical_signature_is_refused() {
        let hw = signer(1);
        let pk = hw.verifying_key().unwrap();
        let (initiator, offer) = Initiator::new().unwrap();
        let (mut reply, _) = respond(&hw, &offer, "rpc", 1_000).unwrap();
        reply.signature = vec![7u8; 64];
        assert!(initiator.complete(&reply, &pk, "rpc", 999).is_err());
    }

    #[test]
    fn a_low_order_or_malformed_offer_is_refused() {
        let hw = signer(1);
        let (_, mut offer) = Initiator::new().unwrap();
        offer.x25519_public = [0; 32];
        assert!(respond(&hw, &offer, "rpc", 1_000).is_err());
        let (_, mut offer) = Initiator::new().unwrap();
        offer.ml_kem_public.pop();
        assert!(respond(&hw, &offer, "rpc", 1_000).is_err());
    }
}
