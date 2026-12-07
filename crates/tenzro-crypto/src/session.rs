//! Session keys for signatures made on a hot path.
//!
//! The node's long-lived identity is an ML-DSA-65 key held in or sealed to
//! hardware, and every signature by it costs a round trip. A process that
//! signs per request instead makes an ML-DSA-65 session key from the OS
//! random source, keeps it only in memory (it is wiped on drop), and has the
//! long-lived key sign one [`SessionCertificate`] naming the session key and
//! when it stops being valid, signed under
//! [`SignatureContext::SessionCertificate`]. Every signature carries that
//! certificate ([`SessionSignature`]), so a verifier that knows the
//! long-lived key checks the certificate first and the signature second, and
//! never needs to have seen the session key before.
//!
//! [`SessionSigner`] replaces its session key once half the lifetime has
//! passed, so a process that runs for weeks costs one long-lived signature
//! per half lifetime. Each replacement falls at a random point of the eighth
//! of the lifetime after that half, so machines started together (a rack
//! powered back on, devices behind one key holder) do not all ask their
//! hardware for a certificate in the same moment.
//!
//! A session key recovered later cannot mint records dated after it expired.
//!
//! A certificate is checked once: [`CertificateCache`] remembers the
//! certificates whose identity signature verified, so a verifier that sees
//! the same session key again pays only for the session signature and the
//! certificate's validity window.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(any(test, feature = "test-keys"))]
use std::sync::Arc;
use std::sync::{LazyLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(any(test, feature = "test-keys"))]
use crate::account_signature::AccountSigner;
use crate::account_signature::{
    AccountPublicKey, AccountSignature, SignatureContext, SlhDsaPolicy, verify_account_signature,
};
use crate::error::{CryptoError, Result};
use crate::keys::{KeyType, PublicKey};
#[cfg(any(test, feature = "test-keys"))]
use crate::pq::MlDsaSigningKey;
use crate::pq::{ML_DSA_65_SIG_LEN, ML_DSA_65_VK_LEN, ml_dsa_verify};
use crate::signatures::{Signature, verify};

/// FIPS 204 context of a session key's signature.
pub const SESSION_SIGNATURE_CONTEXT: &[u8] = b"tenzro/session/ml-dsa-65";

/// Verifies a [`KeyType::MlDsa65`] session signature over `message`.
pub fn verify_session_signature(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    if public_key.len() != ML_DSA_65_VK_LEN || signature.len() != ML_DSA_65_SIG_LEN {
        return Err(CryptoError::InvalidSignature(
            "a session signature is an ML-DSA-65 signature by an ML-DSA-65 key".to_string(),
        ));
    }
    ml_dsa_verify(public_key, SESSION_SIGNATURE_CONTEXT, message, signature)
}

/// A session key: ML-DSA-65, in memory only.
#[cfg(any(test, feature = "test-keys"))]
struct SessionKey(MlDsaSigningKey);

#[cfg(any(test, feature = "test-keys"))]
impl SessionKey {
    fn generate() -> Self {
        Self(MlDsaSigningKey::generate())
    }

    fn public_key(&self) -> PublicKey {
        PublicKey::new(KeyType::MlDsa65, self.0.verifying_key_bytes().to_vec())
    }

    fn sign(&self, message: &[u8]) -> Signature {
        Signature::new(
            KeyType::MlDsa65,
            self.0.sign(SESSION_SIGNATURE_CONTEXT, message),
        )
    }
}

/// How long after it is certified a session key of `lifetime_ms` is
/// replaced: half the lifetime, plus the share of a further eighth that
/// `draw` picks.
#[cfg(any(test, feature = "test-keys"))]
fn renewal_delay_ms(lifetime_ms: u64, draw: u64) -> u64 {
    lifetime_ms / 2 + draw % (lifetime_ms / 8).max(1)
}

/// How long a session key is valid after it is certified.
pub const SESSION_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// A long-lived key's statement that `session_key` may sign for it until
/// `not_after_ms`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCertificate {
    /// The session key: ML-DSA-65.
    pub session_key: PublicKey,
    /// The last millisecond since the Unix epoch at which the session key's
    /// signatures are valid.
    pub not_after_ms: u64,
    /// The long-lived identity's signature over [`SessionCertificate::message`]
    /// under [`SignatureContext::SessionCertificate`].
    pub signature: AccountSignature,
}

impl SessionCertificate {
    /// The bytes the long-lived key `identity` signs.
    pub fn message(
        identity: &AccountPublicKey,
        session_key: &PublicKey,
        not_after_ms: u64,
    ) -> Vec<u8> {
        fn put(m: &mut Vec<u8>, bytes: &[u8]) {
            m.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            m.extend_from_slice(bytes);
        }
        let mut m = Vec::new();
        put(&mut m, &identity.ml_dsa);
        match &identity.slh_dsa {
            Some(slh_dsa) => {
                m.push(1);
                put(&mut m, slh_dsa);
            }
            None => m.push(0),
        }
        m.push(session_key.key_type() as u8);
        put(&mut m, session_key.as_bytes());
        m.extend_from_slice(&not_after_ms.to_le_bytes());
        m
    }

    /// Check that `identity` certified this session key and that the
    /// certificate was valid at `at_ms`.
    pub fn verify(&self, identity: &AccountPublicKey, at_ms: u64) -> Result<()> {
        if self.session_key.key_type() != KeyType::MlDsa65 {
            return Err(CryptoError::InvalidSignature(
                "a session key must be an ML-DSA-65 key".to_string(),
            ));
        }
        if at_ms > self.not_after_ms {
            return Err(CryptoError::InvalidSignature(format!(
                "the session certificate expired at {} ms, before {at_ms} ms",
                self.not_after_ms
            )));
        }
        let message = Self::message(identity, &self.session_key, self.not_after_ms);
        CERTIFICATES.check(&message, &self.signature, || {
            verify_account_signature(
                identity,
                SignatureContext::SessionCertificate,
                &message,
                &self.signature,
                SlhDsaPolicy::WhenPresent,
            )
            .map(|_| ())
        })
    }
}

/// Most certificates a [`CertificateCache`] remembers. Past it the cache
/// starts again empty, so a flood of distinct certificates costs only the
/// checks it would have cost without a cache.
pub const CERTIFICATE_CACHE_CAPACITY: usize = 8192;

/// The certificates whose identity signature verified, by the hash of what
/// was signed and the signature itself. Only that check is remembered: the
/// validity window is checked on every use, so a remembered certificate
/// still expires.
#[derive(Debug, Default)]
pub struct CertificateCache {
    verified: RwLock<HashSet<[u8; 32]>>,
    hits: AtomicU64,
}

static CERTIFICATES: LazyLock<CertificateCache> = LazyLock::new(CertificateCache::default);

impl CertificateCache {
    /// An empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// The process-wide cache that [`SessionCertificate::verify`] uses.
    pub fn global() -> &'static CertificateCache {
        &CERTIFICATES
    }

    fn entry(message: &[u8], signature: &AccountSignature) -> [u8; 32] {
        let encoded = serde_json::to_vec(signature).unwrap_or_default();
        Sha256::new()
            .chain_update((message.len() as u64).to_le_bytes())
            .chain_update(message)
            .chain_update(&encoded)
            .finalize()
            .into()
    }

    /// Runs `check` for the identity signature `signature` over `message`
    /// unless the same pair verified before, and remembers it when it does.
    pub fn check(
        &self,
        message: &[u8],
        signature: &AccountSignature,
        check: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let entry = Self::entry(message, signature);
        if self
            .verified
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&entry)
        {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        check()?;
        let mut verified = self.verified.write().unwrap_or_else(|e| e.into_inner());
        if verified.len() >= CERTIFICATE_CACHE_CAPACITY {
            verified.clear();
        }
        verified.insert(entry);
        Ok(())
    }

    /// How many checks the cache answered.
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    /// How many certificates it holds.
    pub fn len(&self) -> usize {
        self.verified
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A signature by a session key, with the certificate that binds the session
/// key to a long-lived key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSignature {
    pub certificate: SessionCertificate,
    /// The session key's ML-DSA-65 signature over the message.
    pub signature: Signature,
}

impl SessionSignature {
    /// Check that `identity` certified the session key, that the certificate
    /// was valid at `at_ms`, and that the session key signed `message`.
    ///
    /// A verifier that checks the signature as it arrives passes the current
    /// time ([`SessionSignature::verify_now`]); one that re-checks a stored
    /// record passes the time the record says it was made.
    pub fn verify(&self, identity: &AccountPublicKey, message: &[u8], at_ms: u64) -> Result<()> {
        self.certificate.verify(identity, at_ms)?;
        verify(&self.certificate.session_key, message, &self.signature)
    }

    /// [`SessionSignature::verify`] at the current time.
    pub fn verify_now(&self, identity: &AccountPublicKey, message: &[u8]) -> Result<()> {
        self.verify(identity, message, now_ms())
    }
}

/// One certified session key. The key is wiped when the value is dropped.
#[cfg(any(test, feature = "test-keys"))]
struct Session {
    key: SessionKey,
    certificate: SessionCertificate,
    renew_at_ms: u64,
}

/// Signs with a session key certified by the long-lived identity, replacing the
/// session key once half its lifetime has passed.
#[cfg(any(test, feature = "test-keys"))]
pub struct SessionSigner {
    identity: Arc<dyn AccountSigner>,
    lifetime_ms: u64,
    current: RwLock<Arc<Session>>,
}

#[cfg(any(test, feature = "test-keys"))]
impl SessionSigner {
    /// Make the first session key and have `identity` certify it: one
    /// signature by the long-lived key.
    pub fn new(identity: Arc<dyn AccountSigner>, lifetime: Duration) -> Result<Self> {
        let lifetime_ms = lifetime.as_millis() as u64;
        let first = Self::certify(identity.as_ref(), lifetime_ms)?;
        Ok(Self {
            identity,
            lifetime_ms,
            current: RwLock::new(Arc::new(first)),
        })
    }

    /// The long-lived key the session keys sign for.
    pub fn identity(&self) -> &AccountPublicKey {
        self.identity.public_key()
    }

    fn certify(identity: &dyn AccountSigner, lifetime_ms: u64) -> Result<Session> {
        let key = SessionKey::generate();
        let now = now_ms();
        let not_after_ms = now.saturating_add(lifetime_ms);
        let session_key = key.public_key();
        let signature = identity.sign(
            SignatureContext::SessionCertificate,
            &SessionCertificate::message(identity.public_key(), &session_key, not_after_ms),
        )?;
        Ok(Session {
            key,
            certificate: SessionCertificate {
                session_key,
                not_after_ms,
                signature,
            },
            renew_at_ms: now.saturating_add(renewal_delay_ms(lifetime_ms, rand::random())),
        })
    }

    /// The session key to sign with at `now`, replacing it first when it is
    /// due. A failed replacement keeps the current key while it is still
    /// valid, and the next signature tries again.
    fn session(&self, now: u64) -> Result<Arc<Session>> {
        let current = self
            .current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if now < current.renew_at_ms {
            return Ok(current);
        }
        let mut slot = self.current.write().unwrap_or_else(|e| e.into_inner());
        if now >= slot.renew_at_ms {
            match Self::certify(self.identity.as_ref(), self.lifetime_ms) {
                Ok(next) => *slot = Arc::new(next),
                Err(e) if now > slot.certificate.not_after_ms => return Err(e),
                Err(_) => {}
            }
        }
        Ok(slot.clone())
    }

    /// Sign `message` with the current session key.
    pub fn sign(&self, message: &[u8]) -> Result<SessionSignature> {
        let now = now_ms();
        let session = self.session(now)?;
        if now > session.certificate.not_after_ms {
            return Err(CryptoError::InvalidSignature(
                "the session key has expired and could not be replaced".to_string(),
            ));
        }
        Ok(SessionSignature {
            certificate: session.certificate.clone(),
            signature: session.key.sign(message),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_signature::testing::TestAccountSigner;
    use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

    /// A hardware identity stand-in that counts its signatures.
    struct Counted(TestAccountSigner, AtomicUsize);

    impl AccountSigner for Counted {
        fn sign(&self, context: SignatureContext, msg: &[u8]) -> Result<AccountSignature> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.sign(context, msg)
        }
        fn public_key(&self) -> &AccountPublicKey {
            self.0.public_key()
        }
        fn sign_external(&self, data: &[u8]) -> Result<Vec<u8>> {
            self.0.sign_external(data)
        }
        fn external_public_key(&self) -> &[u8] {
            self.0.external_public_key()
        }
    }

    fn identity() -> Arc<Counted> {
        static SEED: AtomicU8 = AtomicU8::new(1);
        let seed = SEED.fetch_add(1, Ordering::SeqCst);
        Arc::new(Counted(
            TestAccountSigner::new(seed),
            AtomicUsize::new(0),
        ))
    }

    #[test]
    fn many_signatures_cost_one_long_lived_signature() {
        let id = identity();
        let signer = SessionSigner::new(id.clone(), SESSION_LIFETIME).unwrap();
        for i in 0..100u32 {
            let msg = i.to_le_bytes();
            let sig = signer.sign(&msg).unwrap();
            sig.verify_now(id.public_key(), &msg).unwrap();
        }
        assert_eq!(id.1.load(Ordering::SeqCst), 1);
        assert_eq!(signer.identity(), id.public_key());
    }

    #[test]
    fn a_signature_does_not_verify_under_another_identity_or_message() {
        let id = identity();
        let signer = SessionSigner::new(id.clone(), SESSION_LIFETIME).unwrap();
        let sig = signer.sign(b"m").unwrap();
        assert!(sig.verify_now(identity().public_key(), b"m").is_err());
        assert!(sig.verify_now(id.public_key(), b"other").is_err());
    }

    #[test]
    fn a_forged_or_extended_certificate_is_refused() {
        let id = identity();
        let signer = SessionSigner::new(id.clone(), SESSION_LIFETIME).unwrap();
        let sig = signer.sign(b"m").unwrap();

        let mut later = sig.clone();
        later.certificate.not_after_ms += 1;
        assert!(later.verify_now(id.public_key(), b"m").is_err());

        // A session key the identity never certified, with the old certificate.
        let rogue = SessionKey::generate();
        let mut swapped = sig.clone();
        swapped.certificate.session_key = rogue.public_key();
        swapped.signature = rogue.sign(b"m");
        assert!(swapped.verify_now(id.public_key(), b"m").is_err());
    }

    #[test]
    fn an_expired_certificate_is_refused() {
        let id = identity();
        let signer = SessionSigner::new(id.clone(), SESSION_LIFETIME).unwrap();
        let sig = signer.sign(b"m").unwrap();
        let expiry = sig.certificate.not_after_ms;
        assert!(sig.verify(id.public_key(), b"m", expiry).is_ok());
        assert!(sig.verify(id.public_key(), b"m", expiry + 1).is_err());
    }

    #[test]
    fn the_session_key_is_replaced_after_half_its_lifetime() {
        let id = identity();
        let signer = SessionSigner::new(id.clone(), Duration::from_millis(40)).unwrap();
        let first = signer.sign(b"m").unwrap();
        std::thread::sleep(Duration::from_millis(25));
        let second = signer.sign(b"m").unwrap();
        assert_ne!(
            first.certificate.session_key,
            second.certificate.session_key
        );
        assert_eq!(id.1.load(Ordering::SeqCst), 2);
        second.verify_now(id.public_key(), b"m").unwrap();
    }

    #[test]
    fn a_renewal_falls_in_the_eighth_after_half_the_lifetime_and_spreads() {
        let day = SESSION_LIFETIME.as_millis() as u64;
        let delays: Vec<u64> = (0..1_000u64)
            .map(|i| renewal_delay_ms(day, i.wrapping_mul(0x9e37_79b9_7f4a_7c15)))
            .collect();
        assert!(
            delays
                .iter()
                .all(|d| (day / 2..day / 2 + day / 8).contains(d))
        );
        // Spread over the window, not bunched at its start.
        let late = delays.iter().filter(|d| **d >= day / 2 + day / 16).count();
        assert!(
            (300..700).contains(&late),
            "{late} of 1000 in the later half"
        );
        // The extremes of a draw stay inside the window, and a lifetime too
        // short to have an eighth still renews at its half.
        assert_eq!(renewal_delay_ms(day, 0), day / 2);
        assert!(renewal_delay_ms(day, u64::MAX) < day / 2 + day / 8);
        assert_eq!(renewal_delay_ms(4, u64::MAX), 2);
    }

    /// A classical session key is not a session key: a certificate naming an
    /// Ed25519 key is refused even when the identity signed it.
    #[test]
    fn an_ed25519_session_key_is_refused() {
        use crate::signatures::{Ed25519SignerImpl, Signer};
        let id = identity();
        let ed = Ed25519SignerImpl::generate().unwrap();
        let session_key = ed.public_key().clone();
        let not_after_ms = now_ms() + 60_000;
        let signature = id
            .sign(
                SignatureContext::SessionCertificate,
                &SessionCertificate::message(id.public_key(), &session_key, not_after_ms),
            )
            .unwrap();
        let sig = SessionSignature {
            certificate: SessionCertificate {
                session_key,
                not_after_ms,
                signature,
            },
            signature: ed.sign(b"m").unwrap(),
        };
        assert!(sig.verify_now(id.public_key(), b"m").is_err());
    }

    /// A certificate's identity signature is checked once per process: the
    /// second check of the same certificate is answered from the cache, a
    /// certificate that does not verify is never remembered, and a
    /// remembered certificate still expires.
    #[test]
    fn a_certificate_is_checked_once_and_still_expires() {
        let identity: Arc<dyn AccountSigner> = Arc::new(TestAccountSigner::new(9));
        let id = identity.public_key().clone();
        let s = SessionSigner::new(identity, SESSION_LIFETIME)
            .unwrap()
            .sign(b"m")
            .unwrap();
        let cache = CertificateCache::global();
        s.verify_now(&id, b"m").unwrap();
        let hits = cache.hits();
        s.verify_now(&id, b"m").unwrap();
        assert!(
            cache.hits() > hits,
            "the second check was not answered by the cache"
        );

        let mut forged = s.clone();
        forged.certificate.not_after_ms += 1;
        assert!(forged.verify_now(&id, b"m").is_err());
        assert!(forged.verify_now(&id, b"m").is_err());

        assert!(
            s.verify(&id, b"m", s.certificate.not_after_ms + 1).is_err(),
            "a cached certificate outlived its validity"
        );

        let local = CertificateCache::new();
        let mut runs = 0;
        for _ in 0..3 {
            local
                .check(b"msg", &s.certificate.signature, || {
                    runs += 1;
                    Ok(())
                })
                .unwrap();
        }
        assert_eq!(runs, 1);
        assert_eq!(local.hits(), 2);
    }

    #[test]
    fn a_session_key_is_never_a_key_pair() {
        assert!(crate::keys::KeyPair::generate(KeyType::MlDsa65).is_err());
    }
}
