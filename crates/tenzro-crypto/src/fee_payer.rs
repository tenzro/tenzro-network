//! A fee payer's consent to pay one transaction's fee, carried in the
//! transaction's memo.
//!
//! A transaction names the account that pays its fee by carrying that
//! account's consent in its memo: the fixed prefix [`MEMO_PREFIX`], then the
//! payer's account, its ML-DSA-65 public key and its signature, hex, separated by
//! `:`. The memo is part of the transaction hash, so the sender's signature
//! covers the payer and its consent. The payer signs first, over
//! [`consent_digest`]: the whole transaction body (chain id, sender,
//! recipient, nonce, gas limit, gas price, timestamp, expiry and action) and
//! its own account, under [`SignatureContext::FeePayer`]. Its signature
//! therefore pays for that one transaction of that sender on that chain,
//! until it expires, up to `gas_limit * gas_price`, and for nothing else.
//!
//! Nothing here changes how a transaction is encoded: a node that does not
//! apply the fee payer rule reads the memo as a memo and charges the sender.

use sha2::{Digest, Sha256};
use tenzro_types::account_signature::AccountSignature;
use tenzro_types::primitives::Address;
use tenzro_types::transaction::Transaction;

use crate::account_signature::{SignatureContext, SlhDsaPolicy, verify_ml_dsa_component};
use crate::pq::{ML_DSA_65_SIG_LEN, ML_DSA_65_VK_LEN};

/// What a memo that carries a fee payer's consent starts with. The trailing
/// number is the version of the layout after it.
pub const MEMO_PREFIX: &str = "tenzro-fee-payer-2:";

/// Domain tag of [`consent_digest`].
const CONSENT_DOMAIN: &[u8] = b"tenzro/fee-payer/consent/2";

/// A fee payer's consent as a memo carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeePayerConsent {
    /// The account that pays the fee.
    pub fee_payer: Address,
    /// The payer's ML-DSA-65 public key; it names the payer's account.
    pub public_key: Vec<u8>,
    /// The payer's signature over [`consent_digest`]: ML-DSA-65 and, for a
    /// payer that enrolled an SLH-DSA key, the SLH-DSA leg, as the ledger
    /// requires of a transaction signature of the payer's account.
    pub signature: AccountSignature,
}

/// Why a transaction's fee payer is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FeePayerError {
    /// The memo starts with [`MEMO_PREFIX`] and is not a consent.
    #[error("the memo names a fee payer but is not a well-formed consent: {0}")]
    Malformed(&'static str),
    /// The payer is the sender.
    #[error("the fee payer is the sender")]
    IsSender,
    /// The key does not name the payer's account.
    #[error("the fee payer's key does not name its account")]
    WrongKey,
    /// The signature does not verify.
    #[error("the fee payer's signature does not verify: {0}")]
    BadSignature(String),
}

impl FeePayerConsent {
    /// The memo that carries this consent.
    pub fn to_memo(&self) -> String {
        let mut memo = format!(
            "{MEMO_PREFIX}{}:{}:{}",
            hex::encode(self.fee_payer.as_bytes()),
            hex::encode(&self.public_key),
            hex::encode(&self.signature.ml_dsa),
        );
        if let Some(slh_dsa) = &self.signature.slh_dsa {
            memo.push(':');
            memo.push_str(&hex::encode(slh_dsa));
        }
        memo
    }

    /// The consent `memo` carries: `None` for a memo that does not start
    /// with [`MEMO_PREFIX`], an error for one that does and is not a
    /// well-formed consent.
    pub fn from_memo(memo: &str) -> Option<Result<Self, FeePayerError>> {
        let rest = memo.strip_prefix(MEMO_PREFIX)?;
        Some(Self::parse(rest))
    }

    fn parse(rest: &str) -> Result<Self, FeePayerError> {
        let mut parts = rest.split(':');
        let mut field = |what: &'static str| {
            parts
                .next()
                .and_then(|h| hex::decode(h).ok())
                .ok_or(FeePayerError::Malformed(what))
        };
        let fee_payer: [u8; 32] = field("the payer account is not hex")?
            .try_into()
            .map_err(|_| FeePayerError::Malformed("the payer account is not 32 bytes"))?;
        let public_key = field("the payer key is not hex")?;
        if public_key.len() != ML_DSA_65_VK_LEN {
            return Err(FeePayerError::Malformed(
                "the payer key is not a 1952-byte ML-DSA-65 key",
            ));
        }
        let ml_dsa = field("the payer signature is not hex")?;
        if ml_dsa.len() != ML_DSA_65_SIG_LEN {
            return Err(FeePayerError::Malformed(
                "the payer signature is not a 3309-byte ML-DSA-65 signature",
            ));
        }
        let slh_dsa = match parts.next() {
            None => None,
            Some(h) => Some(
                hex::decode(h).map_err(|_| {
                    FeePayerError::Malformed("the payer SLH-DSA signature is not hex")
                })?,
            ),
        };
        if parts.next().is_some() {
            return Err(FeePayerError::Malformed("the consent has too many fields"));
        }
        Ok(Self {
            fee_payer: Address::new(fee_payer),
            public_key,
            signature: AccountSignature { ml_dsa, slh_dsa },
        })
    }
}

/// The fee payer consent `tx` carries in its memo, if its memo names one and
/// its type may name one ([`may_name_fee_payer`]). The memo of any other
/// transaction is not read: its sender did not sign it.
pub fn named_in(tx: &Transaction) -> Option<Result<FeePayerConsent, FeePayerError>> {
    if !may_name_fee_payer(tx) {
        return None;
    }
    FeePayerConsent::from_memo(tx.memo.as_deref()?)
}

/// Whether a transaction of this type may name a fee payer: a native
/// transaction that owes a fee and is not a privileged action. A privileged
/// action is signed over its typed preimage, which carries no memo, and an
/// external wallet's transaction over its raw bytes, so neither sender's
/// signature covers a memo, and anyone could attach one.
pub fn may_name_fee_payer(tx: &Transaction) -> bool {
    !tx.tx_type.is_external()
        && !tx.tx_type.pays_no_fee()
        && tenzro_types::typed_action::action_class(&tx.tx_type).is_none()
}

/// What a fee payer signs to pay the fee of `tx`: SHA-256 over a domain tag,
/// the chain id, the sender, the recipient, the nonce, the gas limit, the gas
/// price, the timestamp, the expiry, the payer's account and the canonical
/// encoding of the action. Everything of the transaction but its memo, which
/// is where the signature goes.
pub fn consent_digest(tx: &Transaction, fee_payer: &Address) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CONSENT_DOMAIN);
    h.update(tx.chain_id.0.to_le_bytes());
    h.update(tx.from.as_bytes());
    h.update(tx.to.as_bytes());
    h.update(tx.nonce.0.to_le_bytes());
    h.update(tx.gas_limit.to_le_bytes());
    h.update(tx.gas_price.to_le_bytes());
    h.update(tx.timestamp.0.to_le_bytes());
    h.update(tx.valid_until.0.to_le_bytes());
    h.update(fee_payer.as_bytes());
    if let Ok(tx_type_json) = serde_json::to_vec(&tx.tx_type) {
        h.update(&tx_type_json);
    }
    h.finalize().into()
}

/// Checks everything about the consent `tx` carries that needs no chain
/// state: the payer is another account, its key names its account, and the
/// ML-DSA-65 leg of its signature verifies over [`consent_digest`] under
/// [`SignatureContext::FeePayer`]. Returns the consent; the caller owes the
/// SLH-DSA leg against the key the payer enrolled, if it enrolled one
/// ([`verify_slh_dsa_leg`]). `None` for a transaction whose memo names no
/// payer.
pub fn verify_ml_dsa(tx: &Transaction) -> Option<Result<FeePayerConsent, FeePayerError>> {
    let consent = match named_in(tx)? {
        Ok(consent) => consent,
        Err(e) => return Some(Err(e)),
    };
    Some(check_ml_dsa(tx, consent))
}

fn check_ml_dsa(
    tx: &Transaction,
    consent: FeePayerConsent,
) -> Result<FeePayerConsent, FeePayerError> {
    if consent.fee_payer == tx.from {
        return Err(FeePayerError::IsSender);
    }
    if !crate::controls_account(&consent.public_key, consent.fee_payer.as_bytes()) {
        return Err(FeePayerError::WrongKey);
    }
    verify_ml_dsa_component(
        &consent.public_key,
        SignatureContext::FeePayer,
        &consent_digest(tx, &consent.fee_payer),
        &consent.signature.ml_dsa,
    )
    .map_err(|e| FeePayerError::BadSignature(e.to_string()))?;
    Ok(consent)
}

/// The SLH-DSA leg of a consent over `digest`, against `enrolled`, the
/// SLH-DSA key the payer's account enrolled in chain state (`None` when it
/// enrolled none), under `policy`.
pub fn verify_slh_dsa_leg(
    enrolled: Option<&[u8]>,
    digest: &[u8],
    signature: &AccountSignature,
    policy: SlhDsaPolicy,
) -> Result<(), FeePayerError> {
    crate::account_signature::verify_slh_dsa_component(
        enrolled,
        SignatureContext::FeePayer,
        digest,
        signature.slh_dsa.as_deref(),
        policy,
    )
    .map(|_| ())
    .map_err(|e| FeePayerError::BadSignature(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_signature::AccountSigner;
    use crate::account_signature::testing::TestAccountSigner;
    use tenzro_types::primitives::{ChainId, Nonce, Timestamp};
    use tenzro_types::transaction::TransactionType;

    fn body(sender: &TestAccountSigner) -> Transaction {
        let mut tx = Transaction::new(
            ChainId::from(9u64),
            sender.address(),
            Address::new([2; 32]),
            Nonce::from(4),
            TransactionType::Transfer { amount: 5 },
            21_000,
            7,
        );
        tx.timestamp = Timestamp::new(1_700_000_000_000);
        tx.valid_until = Timestamp::new(1_700_000_300_000);
        tx
    }

    fn consent(payer: &TestAccountSigner, context: SignatureContext, tx: &Transaction) -> String {
        FeePayerConsent {
            fee_payer: payer.address(),
            public_key: payer.public_key().ml_dsa.clone(),
            signature: payer
                .sign(context, &consent_digest(tx, &payer.address()))
                .unwrap(),
        }
        .to_memo()
    }

    /// A consent round-trips through the memo, and its size is what the
    /// two signature legs cost in hex.
    #[test]
    fn a_consent_travels_in_the_memo() {
        let (sender, payer) = (TestAccountSigner::new(1), TestAccountSigner::new(2));
        let mut tx = body(&sender);
        assert!(named_in(&tx).is_none());
        tx.memo = Some("thanks".into());
        assert!(named_in(&tx).is_none());
        let memo = consent(&payer, SignatureContext::FeePayer, &tx);
        assert!(memo.starts_with(MEMO_PREFIX));
        // Prefix, 32-byte account, 1952-byte key and the 3309-byte
        // ML-DSA-65 signature, in hex with separators: about 10.6 KB.
        assert!(memo.len() > 10_000 && memo.len() < 11_000, "{}", memo.len());
        tx.memo = Some(memo);
        let read = verify_ml_dsa(&tx).unwrap().unwrap();
        assert_eq!(read.fee_payer, payer.address());
        // A payer with no SLH-DSA key enrolled owes no second leg.
        verify_slh_dsa_leg(
            None,
            &consent_digest(&tx, &read.fee_payer),
            &read.signature,
            SlhDsaPolicy::WhenPresent,
        )
        .unwrap();
        // A payer that enrolled one owes it on every consent.
        assert!(
            verify_slh_dsa_leg(
                Some(&[7u8; 48]),
                &consent_digest(&tx, &read.fee_payer),
                &read.signature,
                SlhDsaPolicy::WhenPresent,
            )
            .is_err()
        );
    }

    /// A consent of the format before 0.2.4 (a P-256 key and signature) is
    /// not a consent.
    #[test]
    fn a_p256_consent_is_refused() {
        let old = format!(
            "{MEMO_PREFIX}{}:{}:{}",
            "0".repeat(64),
            "0".repeat(128),
            "0".repeat(128)
        );
        assert!(matches!(
            FeePayerConsent::from_memo(&old),
            Some(Err(FeePayerError::Malformed(_)))
        ));
        assert!(FeePayerConsent::from_memo("tenzro-fee-payer-1:00").is_none());
    }

    /// A memo that starts with the prefix and is not a consent is an error,
    /// never a plain memo.
    #[test]
    fn a_memo_with_the_prefix_must_be_a_consent() {
        for bad in [
            "",
            "zz",
            "00:11:22",
            &format!("{}:{}:{}", "0".repeat(64), "0".repeat(3904), "0".repeat(6616)),
            &format!(
                "{}:{}:{}:00:00",
                "0".repeat(64),
                "0".repeat(3904),
                "0".repeat(6618)
            ),
        ] {
            let memo = format!("{MEMO_PREFIX}{bad}");
            assert!(
                matches!(
                    FeePayerConsent::from_memo(&memo),
                    Some(Err(FeePayerError::Malformed(_)))
                ),
                "{bad}"
            );
        }
        assert!(FeePayerConsent::from_memo("tenzro-fee-payer-3:00").is_none());
    }

    /// The payer's signature is bound to the chain, the sender, the nonce,
    /// the expiry, the gas terms and the action, and to its own context: it
    /// pays for no other transaction.
    #[test]
    fn a_consent_pays_for_one_transaction_only() {
        let (sender, payer) = (TestAccountSigner::new(1), TestAccountSigner::new(2));
        let signed = body(&sender);
        let memo = consent(&payer, SignatureContext::FeePayer, &signed);
        let with_memo = |mut tx: Transaction| {
            tx.memo = Some(memo.clone());
            tx
        };
        assert!(
            verify_ml_dsa(&with_memo(signed.clone()))
                .unwrap()
                .is_ok()
        );

        let other_sender = TestAccountSigner::new(5);
        let changes: [(&str, Box<dyn Fn(&mut Transaction)>); 8] = [
            ("chain id", Box::new(|t| t.chain_id = ChainId::from(10u64))),
            ("sender", Box::new(move |t| t.from = other_sender.address())),
            ("nonce", Box::new(|t| t.nonce = Nonce::from(5))),
            (
                "expiry",
                Box::new(|t| t.valid_until = Timestamp::new(t.valid_until.0 + 1)),
            ),
            ("gas limit", Box::new(|t| t.gas_limit += 1)),
            ("gas price", Box::new(|t| t.gas_price += 1)),
            ("recipient", Box::new(|t| t.to = Address::new([3; 32]))),
            (
                "action",
                Box::new(|t| t.tx_type = TransactionType::Transfer { amount: 6 }),
            ),
        ];
        for (what, change) in &changes {
            let mut tx = signed.clone();
            change(&mut tx);
            assert!(
                matches!(
                    verify_ml_dsa(&with_memo(tx)),
                    Some(Err(FeePayerError::BadSignature(_)))
                ),
                "{what}"
            );
        }

        // The payer's signature under its ordinary transaction context.
        let mut tx = signed.clone();
        tx.memo = Some(consent(&payer, SignatureContext::Transaction, &signed));
        assert!(matches!(
            verify_ml_dsa(&tx),
            Some(Err(FeePayerError::BadSignature(_)))
        ));
        // Another account's key under the payer's name.
        let stranger = TestAccountSigner::new(6);
        let mut forged =
            FeePayerConsent::from_memo(&consent(&stranger, SignatureContext::FeePayer, &signed))
                .unwrap()
                .unwrap();

        forged.fee_payer = payer.address();
        let mut tx = signed.clone();
        tx.memo = Some(forged.to_memo());
        assert_eq!(verify_ml_dsa(&tx), Some(Err(FeePayerError::WrongKey)));
        // The sender naming itself.
        let mut tx = signed.clone();
        tx.memo = Some(consent(&sender, SignatureContext::FeePayer, &signed));
        assert_eq!(verify_ml_dsa(&tx), Some(Err(FeePayerError::IsSender)));
    }

    /// A transaction whose sender's signature does not cover its memo (an
    /// external wallet's, a privileged action) names no payer: its memo is
    /// not read at all, so a memo someone attaches to it changes nothing.
    #[test]
    fn a_memo_the_sender_did_not_sign_names_no_fee_payer() {
        let (sender, payer) = (TestAccountSigner::new(1), TestAccountSigner::new(2));
        let mut tx = body(&sender);
        tx.tx_type = TransactionType::ExternalEvm { raw: vec![1] };
        assert!(!may_name_fee_payer(&tx));
        tx.memo = Some(consent(&payer, SignatureContext::FeePayer, &tx));
        assert!(named_in(&tx).is_none());
        assert!(verify_ml_dsa(&tx).is_none());
        tx.memo = Some(format!("{MEMO_PREFIX}garbage"));
        assert!(named_in(&tx).is_none());
        assert!(may_name_fee_payer(&body(&sender)));
    }
}
