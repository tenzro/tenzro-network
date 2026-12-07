//! Replacing an identity's key without changing its DID.
//!
//! The key of an identity root is an ML-DSA-65 key with an
//! SLH-DSA-SHAKE-192s key beside it. A DID is a function of the ML-DSA-65
//! key the identity was registered with and is never recomputed. A
//! [`KeyRotation`] names the keys that replace the ones in force and is
//! signed over one statement:
//!
//! - by the key being replaced, with both its legs;
//! - by the new key, with both its legs, proving its holder has it.
//!
//! Both legs of both signatures must verify, so a forger of either scheme
//! alone replaces no key.
//!
//! Each rotation carries a sequence number one above the last, so an old
//! rotation cannot be replayed, and states where the new key lives. Only a
//! key in the Secure Enclave or a TPM is hardware-held; a software key is
//! accepted and labelled as software, never presented as hardware.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tenzro_crypto::account_signature::{
    AccountPublicKey, AccountSignature, AccountSigner, SignatureContext, SlhDsaPolicy,
    verify_account_signature,
};

use crate::error::{IdentityError, Result};

/// Domain tag of the rotation statement.
const ROTATION_DOMAIN: &[u8] = b"tenzro/identity/key-rotation/v3\0";

/// The signature context both keys sign the statement under. Rotation has
/// no context of its own in `tenzro-crypto`, so it signs under the one that
/// binds a key to an identity; [`ROTATION_DOMAIN`] in the statement keeps a
/// rotation apart from a registration.
const ROTATION_CONTEXT: SignatureContext = SignatureContext::IdentityRegistration;

/// Where the new key is held.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyBackend {
    /// Apple Secure Enclave.
    SecureEnclave,
    /// A TPM.
    Tpm,
    /// A key held in software. Accepted, and labelled as such.
    Software,
}

impl KeyBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SecureEnclave => "secure_enclave",
            Self::Tpm => "tpm",
            Self::Software => "software",
        }
    }
}

/// What an identity's rotations have recorded on it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotationRecord {
    /// The sequence number of the last rotation applied (the first is 1).
    pub sequence: u64,
    /// Where the key in force is held.
    pub backend: KeyBackend,
    /// The ML-DSA-65 key the identity was registered with: the key its DID
    /// derives from.
    pub inception_key: Vec<u8>,
}

/// A signed replacement of an identity's key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotation {
    pub did: String,
    /// The new key: ML-DSA-65 with SLH-DSA-SHAKE-192s.
    pub new_key: AccountPublicKey,
    pub backend: KeyBackend,
    /// One above the identity's last rotation (the first is 1).
    pub sequence: u64,
    /// Signature over [`KeyRotation::statement`] by the key being replaced,
    /// both legs.
    pub replaced_key_signature: AccountSignature,
    /// Signature over the statement by `new_key`, both legs.
    pub new_key_signature: AccountSignature,
}

impl KeyRotation {
    /// The bytes both keys sign: the DID, the SHA-256 of the key being
    /// replaced, the new ML-DSA-65 key, the new SLH-DSA key, where the new
    /// key lives and the sequence number.
    pub fn statement(
        did: &str,
        replaced_key: &AccountPublicKey,
        new_key: &AccountPublicKey,
        backend: KeyBackend,
        sequence: u64,
    ) -> [u8; 32] {
        fn field(h: &mut Sha256, bytes: &[u8]) {
            h.update((bytes.len() as u32).to_be_bytes());
            h.update(bytes);
        }
        let mut replaced = Sha256::new();
        field(&mut replaced, &replaced_key.ml_dsa);
        field(&mut replaced, replaced_key.slh_dsa.as_deref().unwrap_or_default());
        let mut h = Sha256::new();
        h.update(ROTATION_DOMAIN);
        field(&mut h, did.as_bytes());
        h.update(replaced.finalize());
        field(&mut h, &new_key.ml_dsa);
        field(&mut h, new_key.slh_dsa.as_deref().unwrap_or_default());
        field(&mut h, backend.as_str().as_bytes());
        h.update(sequence.to_be_bytes());
        h.finalize().into()
    }

    /// A rotation of `did` from `replaced`'s key to `new`'s, signed by
    /// both.
    pub fn sign(
        did: &str,
        replaced: &dyn AccountSigner,
        new: &dyn AccountSigner,
        backend: KeyBackend,
        sequence: u64,
    ) -> Result<Self> {
        let statement = Self::statement(
            did,
            replaced.public_key(),
            new.public_key(),
            backend,
            sequence,
        );
        let sign = |signer: &dyn AccountSigner| {
            signer
                .sign(ROTATION_CONTEXT, &statement)
                .map_err(|e| IdentityError::PermissionDenied(format!("key rotation not signed: {e}")))
        };
        Ok(Self {
            did: did.to_string(),
            new_key: new.public_key().clone(),
            backend,
            sequence,
            replaced_key_signature: sign(replaced)?,
            new_key_signature: sign(new)?,
        })
    }

    /// Verify this rotation against the identity's key in force and its
    /// last sequence number.
    pub fn verify(&self, key_in_force: &AccountPublicKey, last_sequence: u64) -> Result<()> {
        let refuse =
            |m: &str| IdentityError::PermissionDenied(format!("key rotation refused: {m}"));
        if AccountPublicKey::new(self.new_key.ml_dsa.clone(), self.new_key.slh_dsa.clone())
            .is_err()
            || self.new_key.slh_dsa.is_none()
        {
            return Err(refuse(
                "the new key is not an ML-DSA-65 key with an SLH-DSA-SHAKE-192s key",
            ));
        }
        if self.sequence != last_sequence.saturating_add(1) {
            return Err(refuse(
                "the sequence number does not follow the last rotation",
            ));
        }
        let statement = Self::statement(
            &self.did,
            key_in_force,
            &self.new_key,
            self.backend,
            self.sequence,
        );
        if verify_account_signature(
            key_in_force,
            ROTATION_CONTEXT,
            &statement,
            &self.replaced_key_signature,
            SlhDsaPolicy::Required,
        )
        .is_err()
        {
            return Err(refuse(
                "the key being replaced did not sign it with both its legs",
            ));
        }
        if verify_account_signature(
            &self.new_key,
            ROTATION_CONTEXT,
            &statement,
            &self.new_key_signature,
            SlhDsaPolicy::Required,
        )
        .is_err()
        {
            return Err(refuse(
                "the new key did not sign it with both its legs, so possession is not proven",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tenzro_crypto::testing::TestAccountSigner;

    /// A rotation of `did` from `replaced` to `new`, held in the Secure
    /// Enclave.
    pub(crate) fn rotation(
        replaced: &TestAccountSigner,
        new: &TestAccountSigner,
        did: &str,
        sequence: u64,
    ) -> KeyRotation {
        KeyRotation::sign(did, replaced, new, KeyBackend::SecureEnclave, sequence).unwrap()
    }

    fn human(signer: &TestAccountSigner) -> String {
        format!(
            "did:tenzro:human:{}",
            tenzro_types::did_derivation::human_id(&signer.public_key().ml_dsa)
        )
    }

    /// Both legs of both keys carry a rotation: without the SLH-DSA leg of
    /// either, or with a key that has no SLH-DSA key, it is refused.
    #[test]
    fn a_rotation_takes_both_legs_of_both_keys() {
        let (old, new) = (
            TestAccountSigner::with_slh_dsa(1),
            TestAccountSigner::with_slh_dsa(2),
        );
        let did = human(&old);
        let r = rotation(&old, &new, &did, 1);
        r.verify(old.public_key(), 0).unwrap();

        let mut no_replaced_slh = r.clone();
        no_replaced_slh.replaced_key_signature.slh_dsa = None;
        let err = no_replaced_slh.verify(old.public_key(), 0).unwrap_err();
        assert!(
            err.to_string()
                .contains("the key being replaced did not sign it with both its legs"),
            "{err}"
        );

        let mut no_new_slh = r.clone();
        no_new_slh.new_key_signature.slh_dsa = None;
        let err = no_new_slh.verify(old.public_key(), 0).unwrap_err();
        assert!(err.to_string().contains("possession is not proven"), "{err}");

        // A new key with no SLH-DSA key is not an identity key.
        let bare = TestAccountSigner::new(3);
        assert!(
            rotation(&old, &bare, &did, 1)
                .verify(old.public_key(), 0)
                .is_err()
        );
        // A key in force with no SLH-DSA key cannot authorise a rotation.
        let did_bare = human(&bare);
        assert!(
            rotation(&bare, &new, &did_bare, 1)
                .verify(bare.public_key(), 0)
                .is_err()
        );
    }

    /// The statement names the key it replaces: a rotation signed over one
    /// key is no rotation of another, and a classical signature is none at
    /// all.
    #[test]
    fn the_statement_binds_the_key_being_replaced() {
        let (old, other, new) = (
            TestAccountSigner::with_slh_dsa(1),
            TestAccountSigner::with_slh_dsa(4),
            TestAccountSigner::with_slh_dsa(2),
        );
        let did = human(&old);
        let r = rotation(&old, &new, &did, 1);
        assert!(r.verify(other.public_key(), 0).is_err());

        // A P-256 signature by the device key in place of the ML-DSA-65 leg.
        let statement =
            KeyRotation::statement(&did, old.public_key(), new.public_key(), r.backend, 1);
        let mut classical = r.clone();
        classical.replaced_key_signature.ml_dsa = old.sign_external(&statement).unwrap();
        assert!(classical.verify(old.public_key(), 0).is_err());
    }

    #[test]
    fn replay_unproven_keys_and_relabelled_backends_are_refused() {
        let (old, new) = (
            TestAccountSigner::with_slh_dsa(1),
            TestAccountSigner::with_slh_dsa(2),
        );
        let did = human(&old);
        let r = rotation(&old, &new, &did, 1);
        assert!(r.verify(old.public_key(), 1).is_err(), "replayed sequence");

        // The new key named, the possession proof made by another key.
        let mut unproven = r.clone();
        unproven.new_key_signature = r.replaced_key_signature.clone();
        assert!(
            unproven.verify(old.public_key(), 0).is_err(),
            "new key possession not proven"
        );

        let mut relabelled = r.clone();
        relabelled.backend = KeyBackend::Tpm;
        assert!(
            relabelled.verify(old.public_key(), 0).is_err(),
            "the backend label is signed"
        );

        let mut moved = r;
        moved.did = human(&new);
        assert!(moved.verify(old.public_key(), 0).is_err(), "the DID is signed");
    }
}
