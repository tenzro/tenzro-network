//! The node's batch signing: its machine identity key, in hardware, signs
//! the Merkle root of the records waiting for a signature (see
//! `tenzro_crypto::batch`). A timer thread drives the flush interval; no
//! private key is held in this process.

use std::sync::{Arc, Weak};
use std::time::Duration;

use tenzro_crypto::batch::{BatchParams, BatchService};
use tenzro_crypto::account_signature::AccountSigner;
use tracing::{info, warn};

/// What bounds batch signing. Governed by node configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchSigningParams {
    /// A batch of this many records is signed at once.
    pub max_batch: usize,
    /// A non-empty batch is signed when its oldest record has waited this long.
    pub flush_interval_ms: u64,
    /// The least time between two immediate (unbatched) hardware signatures.
    pub immediate_min_interval_ms: u64,
    /// How long a caller waits, beyond the flush interval, for the hardware
    /// to answer. A hardware TPM takes seconds per signature.
    pub hardware_budget_ms: u64,
}

impl Default for BatchSigningParams {
    fn default() -> Self {
        Self {
            max_batch: 32,
            flush_interval_ms: 2_000,
            immediate_min_interval_ms: 1_000,
            hardware_budget_ms: 15_000,
        }
    }
}

impl BatchSigningParams {
    /// How long a record waits for its batch signature.
    pub fn receipt_wait(&self) -> Duration {
        Duration::from_millis(
            self.flush_interval_ms
                .saturating_add(self.hardware_budget_ms),
        )
    }
}

/// Opens a machine identity key: `label` in hardware, as the platform or the
/// key holder (and through it the providers' TPMs) hands it out.
pub type IdentityOpener = Box<dyn FnOnce(&str) -> Result<Arc<dyn AccountSigner>, String> + Send>;

/// Why batch signing cannot start. A node that gets one refuses to start; it
/// does not run with unsigned records.
pub fn refusal_no_identity() -> String {
    "this node has no machine identity key in hardware and no provider set to hold it. A \
     TPM-less machine reaches its key in a provider's TPM through the key holder \
     (`tenzro-node tpm key-holder`, then `--tpm-key-holder`); a machine with a TPM 2.0 or \
     Secure Enclave opens its own. There is no keyless mode: records are never left unsigned."
        .to_string()
}

/// Builds the batch service from the identity openers, tried in order: the
/// first that opens is used (a provider that is down is skipped). `has_local`
/// is whether this machine has a TPM or Secure Enclave, `provider_set`
/// whether a provider set holds the key instead.
pub fn build_batch_service(
    label: &str,
    params: BatchSigningParams,
    has_local: bool,
    provider_set: bool,
    openers: Vec<IdentityOpener>,
) -> Result<Arc<BatchService>, String> {
    if !has_local && !provider_set {
        return Err(refusal_no_identity());
    }
    let mut why = Vec::new();
    let mut identity = None;
    for open in openers {
        match open(label) {
            Ok(i) => {
                identity = Some(i);
                break;
            }
            Err(e) => why.push(e),
        }
    }
    let Some(identity) = identity else {
        return Err(format!(
            "the machine identity key does not open ({}); a node does not start without it",
            if why.is_empty() {
                "no provider configured".to_string()
            } else {
                why.join("; ")
            }
        ));
    };
    let service = BatchService::new(
        identity,
        BatchParams {
            max_batch: params.max_batch,
            flush_interval_ms: params.flush_interval_ms,
        },
        params.immediate_min_interval_ms,
    )
    .map(Arc::new)
    .map_err(|e| format!("batch signing cannot start: {e}"))?;
    spawn_ticker(Arc::downgrade(&service), params);
    info!(
        max_batch = params.max_batch,
        flush_interval_ms = params.flush_interval_ms,
        "batch signing started"
    );
    Ok(service)
}

/// The node's batch service over the machine identity key `label`: opened in
/// this machine's hardware, or at the providers through the key holder when
/// the machine has no TPM. Every batch root is signed by that hardware.
pub fn open_batch_service(
    label: &str,
    params: BatchSigningParams,
) -> Result<Arc<BatchService>, String> {
    // The unit tests of this crate start whole nodes on machines that have no
    // TPM (CI, a device-hidden sandbox); they open a test signer, and this
    // branch does not exist in a build without `cfg(test)`.
    #[cfg(test)]
    {
        build_batch_service(
            label,
            params,
            true,
            false,
            vec![Box::new(|_| {
                Ok(
                    Arc::new(tenzro_crypto::account_signature::testing::TestAccountSigner::new(
                        7,
                    )) as Arc<dyn AccountSigner>,
                )
            })],
        )
    }
    #[cfg(not(test))]
    build_batch_service(
        label,
        params,
        tenzro_device_key::signer::platform_backend().is_some(),
        crate::identity_bootstrap::remote_tpm_configured(),
        vec![Box::new(|label| {
            tenzro_device_key::HardwareAccountSigner::open_or_create(label)
                .map(|s| Arc::new(s) as Arc<dyn AccountSigner>)
                .map_err(|e| e.to_string())
        })],
    )
}

/// Paces the batch ticker while the hardware does not sign: each failure
/// doubles the pause before the next try (up to five seconds), and the
/// failure is logged on the first miss and then once a minute.
struct RetryPace {
    every: Duration,
    gate: tenzro_device_key::retry::RetryGate,
    last_log: Option<std::time::Instant>,
}

impl RetryPace {
    fn new(every: Duration) -> Self {
        Self {
            every,
            gate: tenzro_device_key::retry::RetryGate::new(every, Duration::from_secs(5)),
            last_log: None,
        }
    }

    fn due(&self) -> bool {
        self.gate.check(std::time::Instant::now()).is_ok()
    }

    fn ok(&mut self) {
        self.gate.succeeded();
        self.last_log = None;
    }

    /// Records a failure; the failure count when it is time to log it.
    fn failed(&mut self) -> Option<u32> {
        let now = std::time::Instant::now();
        self.gate.failed(now);
        let _ = self.every;
        let log = self
            .last_log
            .is_none_or(|at| now.duration_since(at) >= Duration::from_secs(60));
        log.then(|| {
            self.last_log = Some(now);
            self.gate.failures()
        })
    }
}

fn spawn_ticker(service: Weak<BatchService>, params: BatchSigningParams) {
    let every = Duration::from_millis((params.flush_interval_ms / 4).max(50));
    let _ = std::thread::Builder::new()
        .name("batch-tick".into())
        .spawn(move || {
            // Callers block on the batch signature, so a flush is not
            // deferred work: it queues behind votes and blocks at the TPM,
            // but not behind every other command (a deferred command may wait
            // ten seconds for each TPM command of a flush, and a flush needs
            // several). Between tries the ticker pauses while the chip does
            // not sign.
            let mut pace = RetryPace::new(every);
            loop {
                std::thread::sleep(every);
                if !pace.due() {
                    continue;
                }
                let Some(svc) = service.upgrade() else { return };
                match svc.tick(tenzro_crypto::session::now_ms()) {
                    Ok(_) => pace.ok(),
                    Err(e) => {
                        if let Some(failures) = pace.failed() {
                            warn!(
                                error = %e,
                                failures,
                                "batch signing: the hardware did not sign; will retry"
                            )
                        }
                    }
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use tenzro_crypto::batch::RecordSigner as _;
    use tenzro_crypto::account_signature::AccountPublicKey;
    use tenzro_crypto::account_signature::testing::TestAccountSigner;

    fn ok(seed: u8) -> IdentityOpener {
        Box::new(move |_| {
            let s: Arc<dyn AccountSigner> = Arc::new(TestAccountSigner::new(seed));
            Ok(s)
        })
    }
    fn down(why: &'static str) -> IdentityOpener {
        Box::new(move |_| Err(why.to_string()))
    }
    const P: BatchSigningParams = BatchSigningParams {
        max_batch: 2,
        flush_interval_ms: 1_000,
        immediate_min_interval_ms: 0,
        hardware_budget_ms: 1_000,
    };

    /// A hardware that takes `delay` per signature.
    struct SlowHardware(TestAccountSigner, Duration);
    impl AccountSigner for SlowHardware {
        fn sign(
            &self,
            c: tenzro_crypto::SignatureContext,
            m: &[u8],
        ) -> tenzro_crypto::Result<tenzro_crypto::AccountSignature> {
            std::thread::sleep(self.1);
            self.0.sign(c, m)
        }
        fn public_key(&self) -> &AccountPublicKey {
            self.0.public_key()
        }
        fn sign_external(&self, d: &[u8]) -> tenzro_crypto::Result<Vec<u8>> {
            self.0.sign_external(d)
        }
        fn external_public_key(&self) -> &[u8] {
            self.0.external_public_key()
        }
    }

    fn slow_service(delay_ms: u64, params: BatchSigningParams) -> Arc<BatchService> {
        let opener: IdentityOpener = Box::new(move |_| {
            Ok(Arc::new(SlowHardware(
                TestAccountSigner::new(63),
                Duration::from_millis(delay_ms),
            )) as Arc<dyn AccountSigner>)
        });
        build_batch_service("l", params, true, false, vec![opener]).unwrap()
    }

    #[test]
    fn records_queued_behind_a_slow_hardware_are_all_signed_within_the_wait() {
        // 400 ms per signature, eight records requested at once: one batch,
        // one signature, every record verifies and none waits past the
        // node's own record wait.
        let params = BatchSigningParams {
            max_batch: 32,
            flush_interval_ms: 300,
            ..BatchSigningParams::default()
        };
        let svc = slow_service(400, params);
        let signer = Arc::new(tenzro_crypto::batch::BatchRecordSigner::new(
            svc.clone(),
            params.receipt_wait(),
        ));
        let started = std::time::Instant::now();
        let workers: Vec<_> = (0..8u8)
            .map(|i| {
                let signer = signer.clone();
                std::thread::spawn(move || {
                    let msg = vec![i; 8];
                    let sig = signer.sign_record(&msg).expect("signed in time");
                    (msg, sig)
                })
            })
            .collect();
        for w in workers {
            let (msg, sig) = w.join().unwrap();
            sig.verify_now(svc.identity(), &msg).unwrap();
        }
        assert!(started.elapsed() < params.receipt_wait());
    }

    /// A hardware that answers no signature.
    struct DeadHardware(TestAccountSigner);
    impl AccountSigner for DeadHardware {
        fn sign(
            &self,
            _: tenzro_crypto::SignatureContext,
            _: &[u8],
        ) -> tenzro_crypto::Result<tenzro_crypto::AccountSignature> {
            Err(tenzro_crypto::CryptoError::InvalidSignature(
                "the hardware does not answer".into(),
            ))
        }
        fn public_key(&self) -> &AccountPublicKey {
            self.0.public_key()
        }
        fn sign_external(&self, d: &[u8]) -> tenzro_crypto::Result<Vec<u8>> {
            self.0.sign_external(d)
        }
        fn external_public_key(&self) -> &[u8] {
            self.0.external_public_key()
        }
    }

    #[test]
    fn a_hardware_that_never_signs_fails_the_record_loudly() {
        let params = BatchSigningParams {
            flush_interval_ms: 100,
            ..P
        };
        let opener: IdentityOpener = Box::new(|_| {
            Ok(Arc::new(DeadHardware(TestAccountSigner::new(64))) as Arc<dyn AccountSigner>)
        });
        let svc = build_batch_service("l", params, true, false, vec![opener]).unwrap();
        let signer = tenzro_crypto::batch::BatchRecordSigner::new(svc, Duration::from_millis(300));
        let err = signer.sign_record(b"x").unwrap_err();
        assert!(err.to_string().contains("not signed in time"), "{err}");
    }

    #[test]
    fn a_record_whose_batch_is_at_a_slow_hardware_is_signed_late() {
        let params = BatchSigningParams {
            flush_interval_ms: 100,
            ..P
        };
        // The hardware takes longer than the signer waits: the record is
        // signed when the hardware answers, not refused while it works.
        let svc = slow_service(900, params);
        let signer =
            tenzro_crypto::batch::BatchRecordSigner::new(svc.clone(), Duration::from_millis(300));
        let sig = signer.sign_record(b"x").expect("signed late");
        sig.verify_now(svc.identity(), b"x").unwrap();
    }

    #[test]
    fn a_local_hardware_key_signs_batches() {
        let svc = build_batch_service("l", P, true, false, vec![ok(61)]).unwrap();
        let now = tenzro_crypto::session::now_ms();
        let a = svc.submit(b"a".to_vec(), now).unwrap();
        let b = svc.submit(b"b".to_vec(), now).unwrap();
        for (t, m) in [(a, b"a"), (b, b"b")] {
            t.wait(std::time::Duration::from_millis(100))
                .unwrap()
                .verify(svc.identity(), m, now, 0)
                .unwrap();
        }
    }

    #[test]
    fn a_tpmless_node_uses_the_second_provider_when_the_first_is_down() {
        let svc = build_batch_service(
            "l",
            P,
            false,
            true,
            vec![down("provider 1: did not answer"), ok(62)],
        )
        .unwrap();
        let now = tenzro_crypto::session::now_ms();
        let s = svc.sign_now(b"x".to_vec(), now).unwrap();
        s.verify(svc.identity(), b"x", now, 0).unwrap();
        // Every provider down: refused, naming each reason.
        let err = build_batch_service(
            "l",
            P,
            false,
            true,
            vec![down("provider 1: down"), down("provider 2: down")],
        )
        .err()
        .unwrap();
        assert!(
            err.contains("provider 1") && err.contains("provider 2"),
            "{err}"
        );
    }

    #[test]
    fn no_key_and_no_provider_is_refused_at_start_up() {
        let err = build_batch_service("l", P, false, false, vec![ok(63)])
            .err()
            .unwrap();
        assert!(
            err.contains("no provider set") && err.contains("never left unsigned"),
            "{err}"
        );
    }

    #[test]
    fn a_root_verifies_only_for_its_own_message_and_key_and_a_stripped_signature_never_does() {
        let svc = build_batch_service("l", P, true, false, vec![ok(66)]).unwrap();
        let now = tenzro_crypto::session::now_ms();
        let sig = svc.sign_now(b"y".to_vec(), now).unwrap();
        sig.verify(svc.identity(), b"y", now, 0).unwrap();
        // Another message, or another identity's key, is refused.
        assert!(sig.verify(svc.identity(), b"other", now, 0).is_err());
        let other = TestAccountSigner::new(68);
        assert!(sig.verify(other.public_key(), b"y", now, 0).is_err());
        // A root with its ML-DSA-65 signature stripped, or one that is only a
        // P-256 signature, verifies under no key.
        let mut stripped = sig.clone();
        stripped.root.signature.ml_dsa = Vec::new();
        assert!(stripped.verify(svc.identity(), b"y", now, 0).is_err());
        let mut p256 = sig.clone();
        p256.root.signature.ml_dsa = other.sign_external(b"y").unwrap();
        assert!(p256.verify(svc.identity(), b"y", now, 0).is_err());
    }

    #[test]
    fn a_replayed_root_cannot_be_moved_in_time() {
        let svc = build_batch_service("l", P, true, false, vec![ok(67)]).unwrap();
        let now = tenzro_crypto::session::now_ms();
        let sig = svc.sign_now(b"z".to_vec(), now).unwrap();
        // Changing the signing date breaks the signature.
        let mut moved = sig.clone();
        moved.root.signed_at_ms = now.saturating_sub(10_000);
        assert!(moved.verify(svc.identity(), b"z", now, 60_000).is_err());
    }
}

/// A record signer that waits for its hardware batch without stalling the
/// async runtime thread it is called from.
#[derive(Clone)]
pub struct RuntimeSigner(Arc<dyn tenzro_crypto::batch::RecordSigner>);

impl RuntimeSigner {
    pub fn new(inner: Arc<dyn tenzro_crypto::batch::RecordSigner>) -> Self {
        Self(inner)
    }

    /// The identity key the signatures verify under.
    pub fn identity(&self) -> &tenzro_crypto::account_signature::AccountPublicKey {
        self.0.identity()
    }
}

impl tenzro_crypto::batch::RecordSigner for RuntimeSigner {
    fn identity(&self) -> &tenzro_crypto::account_signature::AccountPublicKey {
        self.0.identity()
    }
    fn sign_record(
        &self,
        message: &[u8],
    ) -> tenzro_crypto::Result<tenzro_crypto::batch::RecordSignature> {
        match tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()) {
            Ok(tokio::runtime::RuntimeFlavor::MultiThread) => {
                tokio::task::block_in_place(|| self.0.sign_record(message))
            }
            _ => self.0.sign_record(message),
        }
    }
}

/// Test support: a record signer over a hardware batch that signs at once.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Arc;
    use tenzro_crypto::batch::{BatchParams, BatchService, RecordSignature, RecordSigner};
    use tenzro_crypto::account_signature::AccountPublicKey;
    use tenzro_crypto::account_signature::testing::TestAccountSigner;

    pub struct Immediate(pub Arc<BatchService>);

    impl Immediate {
        pub fn new(seed: u8) -> Self {
            Self(Arc::new(
                BatchService::new(
                    Arc::new(TestAccountSigner::new(seed)),
                    BatchParams {
                        max_batch: 8,
                        flush_interval_ms: 1_000,
                    },
                    0,
                )
                .unwrap(),
            ))
        }
    }

    impl RecordSigner for Immediate {
        fn identity(&self) -> &AccountPublicKey {
            self.0.identity()
        }
        fn sign_record(&self, m: &[u8]) -> tenzro_crypto::Result<RecordSignature> {
            self.0
                .sign_now(m.to_vec(), tenzro_crypto::session::now_ms())
                .map(RecordSignature::batched)
        }
    }
}
