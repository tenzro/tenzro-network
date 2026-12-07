//! macOS / iOS Secure Enclave backend, over CryptoKit.
//!
//! # Why this does not use `security-framework`
//!
//! The previous implementation called `SecKeyCreateRandomKey` with
//! `kSecAttrTokenIDSecureEnclave` and asked for persistence via
//! `Location::DefaultFileKeychain`. That combination cannot work:
//!
//! * `security-framework`'s own docs state that keys in the Secure Enclave
//!   **must** use the data-protection keychain — which is entitlement-gated and
//!   returns `-34018 errSecMissingEntitlement` without a provisioning profile.
//! * `Location::DefaultFileKeychain` never reaches the generated dictionary at
//!   all; in `GenerateKeyOptions::to_dictionary` it falls into the catch-all arm,
//!   so its only effect is setting `kSecAttrIsPermanent`.
//!
//! Measured on an M2, macOS 15.1.1: a transient SE key succeeds and is genuine
//! (`kSecAttrTokenID == com.apple.setoken`, private export refused), while the
//! persistent form returns `-34018`. The old `create()` caught that error and
//! fell back to a **session-only** key, so the device public key changed on
//! every process start and any secret wrapped to it became unrecoverable at exit.
//!
//! CryptoKit's `SecureEnclave` API never touches the keychain — it returns a
//! SEP-wrapped blob that the caller stores — so the entitlement gate is simply
//! not in the path. That is what keeps an Apple node permissionless. CryptoKit
//! is Swift-only, hence the shim in `swift/TenzroSE.swift`.
//!
//! # Shape
//!
//! One `SecKey` used to serve both ECDSA and ECIES. CryptoKit's
//! `SecureEnclave.P256.Signing` and `.KeyAgreement` are distinct types with
//! distinct blobs, so a key directory holds **two** files, `sign.key` and
//! `agree.key`. [`DeviceKey::public_key`] returns the *signing* key's public
//! half — that is the device's identity — while wrap/unwrap use the agreement
//! key. [`agreement_public_key`] exposes the other half for callers that wrap a
//! secret from the public side alone.

use super::{Attestation, DeviceKey, DeviceKeyError, DevicePublicKey, DeviceSignature, Result};
use std::ffi::CString;
use std::os::raw::c_char;
use std::path::{Path, PathBuf};

// Mirrors the TZDK_* codes in swift/TenzroSE.swift.
const TZDK_OK: i32 = 0;
const TZDK_ERR_UNAVAILABLE: i32 = -1;
const TZDK_ERR_NOT_FOUND: i32 = -2;
const TZDK_ERR_IO: i32 = -3;
const TZDK_ERR_CRYPTO: i32 = -4;
const TZDK_ERR_BADARG: i32 = -5;
const TZDK_ERR_BUFFER: i32 = -6;
const TZDK_ERR_CORRUPT: i32 = -7;

// Edition 2024 requires extern blocks to be declared unsafe.
unsafe extern "C" {
    fn tzdk_available() -> i32;
    fn tzdk_create(dir: *const c_char, require_user_presence: i32) -> i32;
    fn tzdk_selftest(dir: *const c_char) -> i32;
    fn tzdk_public_key(dir: *const c_char, out: *mut u8) -> i32;
    fn tzdk_agreement_public_key(dir: *const c_char, out: *mut u8) -> i32;
    fn tzdk_sign_prehash(dir: *const c_char, hash: *const u8, out: *mut u8) -> i32;
    fn tzdk_wrap_secret(
        dir: *const c_char,
        secret: *const u8,
        secret_len: usize,
        out: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32;
    fn tzdk_unwrap_secret(
        dir: *const c_char,
        ct: *const u8,
        ct_len: usize,
        out: *mut u8,
        out_cap: usize,
        out_len: *mut usize,
    ) -> i32;
    fn tzdk_identity(dir: *const c_char, out: *mut u8) -> i32;
    fn tzdk_ecdh(dir: *const c_char, peer_enc: *const u8, peer_enc_len: usize, out: *mut u8)
    -> i32;
    fn tzdk_agreement_public_key_sec1(dir: *const c_char, out: *mut u8) -> i32;
    fn tzdk_delete(dir: *const c_char) -> i32;
}

/// The device's two public halves plus the signature that ties them together.
///
/// Because the device is backed by two hardware keys, something has to say
/// which one speaks for it. `signing` is the identity; `agreement` is a
/// subordinate credential, and `binding` is `signing`'s signature over it. This
/// mirrors MLS (RFC 9420) `LeafNode` and Signal's X3DH signed prekey.
#[derive(Clone, Debug)]
pub struct DeviceIdentity {
    /// Raw `x ‖ y`. This is the device public key — the one to register.
    pub signing: DevicePublicKey,
    /// Raw `x ‖ y`. Wrap secrets to this, never to `signing`.
    pub agreement: DevicePublicKey,
    /// ECDSA `r ‖ s` by `signing` over `SHA256(BINDING_CONTEXT ‖ agreement)`.
    pub binding: DeviceSignature,
}

/// Domain separation for [`DeviceIdentity::binding`]. Must match the Swift side.
pub const BINDING_CONTEXT: &[u8] = b"tenzro/device-binding/v1";

impl DeviceIdentity {
    /// The bytes a verifier must hash and check `binding` against.
    ///
    /// A peer that skips this check can be steered onto an attacker's agreement
    /// key while believing it is talking to `signing` — so verification is not
    /// optional, and this helper exists so no caller has to reconstruct it.
    pub fn binding_message(&self) -> Vec<u8> {
        let mut m = Vec::with_capacity(BINDING_CONTEXT.len() + 64);
        m.extend_from_slice(BINDING_CONTEXT);
        m.extend_from_slice(&self.agreement);
        m
    }
}

/// Read this device's identity: both public keys and the binding signature.
pub fn identity(label: &str) -> Result<DeviceIdentity> {
    let d = c_dir(&dir_for(label))?;
    let (rc, buf) = answered("identity", move || {
        let mut buf = [0u8; 192];
        let rc = unsafe { tzdk_identity(d.as_ptr(), buf.as_mut_ptr()) };
        (rc, buf)
    })?;
    if rc != TZDK_OK {
        return Err(err(rc, "identity"));
    }
    let mut signing = [0u8; 64];
    let mut agreement = [0u8; 64];
    let mut binding = [0u8; 64];
    signing.copy_from_slice(&buf[0..64]);
    agreement.copy_from_slice(&buf[64..128]);
    binding.copy_from_slice(&buf[128..192]);
    Ok(DeviceIdentity {
        signing,
        agreement,
        binding,
    })
}

fn err(code: i32, op: &str) -> DeviceKeyError {
    match code {
        TZDK_ERR_NOT_FOUND => DeviceKeyError::NotFound(op.to_string()),
        TZDK_ERR_UNAVAILABLE => DeviceKeyError::Enclave("no Secure Enclave on this machine".into()),
        TZDK_ERR_CORRUPT => DeviceKeyError::Enclave(format!(
            "{op}: the stored enclave blob failed its sanity check; the key must be \
             re-enrolled (its secrets are not recoverable)"
        )),
        TZDK_ERR_IO => DeviceKeyError::Enclave(format!("{op}: reading or writing the key blob")),
        TZDK_ERR_CRYPTO => DeviceKeyError::Enclave(format!("{op}: the Secure Enclave refused")),
        TZDK_ERR_BADARG => DeviceKeyError::Enclave(format!("{op}: invalid argument")),
        TZDK_ERR_BUFFER => DeviceKeyError::Enclave(format!("{op}: output buffer too small")),
        other => DeviceKeyError::Enclave(format!("{op}: unexpected shim code {other}")),
    }
}

/// Where a label's key material lives.
///
/// The label is hashed rather than used as a path component: labels come from
/// callers, and a label of `../../x` must not be able to steer writes. Override
/// with `TENZRO_DEVICE_KEY_DIR` — a daemon with no home directory needs that. `TENZRO_APP_ID` (the embedding app's bundle id) puts the keys in a directory of its own.
fn dir_for(label: &str) -> PathBuf {
    key_root().join(hex::encode(super::credential_id_for_label(label)))
}

pub(crate) fn key_root() -> PathBuf {
    if let Some(dir) = std::env::var_os("TENZRO_DEVICE_KEY_DIR") {
        return PathBuf::from(dir);
    }
    // An app that carries the node names itself with its bundle id: its keys sit apart from every other app's.
    let app = std::env::var("TENZRO_APP_ID").ok();
    super::app_key_dir(&default_root(), app.as_deref())
}

fn default_root() -> PathBuf {
    // ~/Library/Application Support/Tenzro/device-keys
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join("Library/Application Support/Tenzro/device-keys");
    }
    PathBuf::from("/var/db/tenzro/device-keys")
}

fn c_dir(dir: &Path) -> Result<CString> {
    CString::new(dir.as_os_str().as_encoded_bytes())
        .map_err(|_| DeviceKeyError::Enclave("key path contains an interior NUL".into()))
}

/// How long a call that reaches the enclave may take before this process
/// stops waiting for it. A working enclave answers in milliseconds; a macOS
/// virtual machine or a process without access to the enclave can leave the
/// call waiting indefinitely, with no prompt and no error.
const ANSWER_WITHIN: std::time::Duration = std::time::Duration::from_secs(10);

/// The first call that went unanswered. Once set, every later call refuses at
/// once, naming it, instead of queueing behind the one still waiting.
static UNANSWERED: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

/// One call into the enclave at a time in this process. The node signs from several tasks at
/// once (consensus, batch signing, machine registration); each call is a round trip to the
/// system's authentication daemon, and concurrent calls cancel each other there
/// (LocalAuthentication -4, "Canceled by another authentication"). Every path that reaches
/// the shim takes this lock, whether it runs on a worker thread under a deadline
/// ([`answered`]) or on the caller's thread ([`serialised`]).
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Run one shim call on this thread, alone. After the enclave has failed to answer, every
/// call refuses at once, as [`answered`] does.
fn serialised<T>(f: impl FnOnce() -> T) -> Result<T> {
    if let Some(first) = UNANSWERED.get() {
        return Err(no_access(first));
    }
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(first) = UNANSWERED.get() {
        return Err(no_access(first));
    }
    Ok(f())
}

fn no_access(call: &str) -> DeviceKeyError {
    DeviceKeyError::Enclave(format!(
        "no Secure Enclave access in this environment: the enclave did not answer `{call}` \
         within {} s. This happens in a macOS virtual machine and in a process the system \
         does not let reach the Secure Enclave; run on a Mac with a Secure Enclave, as a \
         logged-in user",
        ANSWER_WITHIN.as_secs()
    ))
}

/// Run a call into the enclave on its own thread and wait for it for at most
/// [`ANSWER_WITHIN`]. On timeout the thread is left behind (an enclave call
/// cannot be cancelled) and the caller gets a refusal naming the call.
fn answered<T: Send + 'static>(
    call: &'static str,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T> {
    if let Some(first) = UNANSWERED.get() {
        return Err(no_access(first));
    }
    // The 10 s answer window starts when the call does, not when it queued.
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(first) = UNANSWERED.get() {
        return Err(no_access(first));
    }
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("secure-enclave".into())
        .spawn(move || {
            let _ = tx.send(f());
        })
        .map_err(|e| {
            DeviceKeyError::Enclave(format!("{call}: cannot start the enclave call: {e}"))
        })?;
    rx.recv_timeout(ANSWER_WITHIN)
        .map_err(|_| no_access(UNANSWERED.get_or_init(|| call)))
}

/// Whether this process can use a Secure Enclave, and why not when it cannot.
/// Answered once per process.
pub fn probe() -> Result<()> {
    static PROBE: std::sync::OnceLock<std::result::Result<(), String>> = std::sync::OnceLock::new();
    PROBE
        .get_or_init(
            || {
                match answered("isAvailable", || unsafe { tzdk_available() == 1 }) {
            Ok(true) => Ok(()),
            Ok(false) if cfg!(target_arch = "x86_64") => Err(
                "this Mac has no Secure Enclave: an Intel Mac has one only with the T2 security \
                 chip, and this one has none (or is a virtual machine)"
                    .into(),
            ),
            Ok(false) => Err("this machine has no Secure Enclave".into()),
            Err(DeviceKeyError::Enclave(m)) => Err(m),
            Err(e) => Err(e.to_string()),
        }
            },
        )
        .clone()
        .map_err(DeviceKeyError::Enclave)
}

/// True if this process can use a Secure Enclave.
pub fn available() -> bool {
    probe().is_ok()
}

struct SeKey {
    label: String,
    dir: PathBuf,
}

impl SeKey {
    fn cdir(&self) -> Result<CString> {
        c_dir(&self.dir)
    }
}

impl DeviceKey for SeKey {
    fn label(&self) -> &str {
        &self.label
    }

    fn public_key(&self) -> Result<DevicePublicKey> {
        let d = self.cdir()?;
        let mut out = [0u8; 64];
        let rc = serialised(|| unsafe { tzdk_public_key(d.as_ptr(), out.as_mut_ptr()) })?;
        if rc != TZDK_OK {
            return Err(err(rc, "public_key"));
        }
        Ok(out)
    }

    fn sign_prehash(&self, hash: &[u8; 32]) -> Result<DeviceSignature> {
        let d = self.cdir()?;
        let mut out = [0u8; 64];
        let rc = serialised(|| unsafe {
            tzdk_sign_prehash(d.as_ptr(), hash.as_ptr(), out.as_mut_ptr())
        })?;
        if rc != TZDK_OK {
            return Err(err(rc, "sign_prehash"));
        }
        Ok(out)
    }

    fn wrap_secret(&self, secret: &[u8]) -> Result<Vec<u8>> {
        if secret.is_empty() {
            return Err(DeviceKeyError::Enclave("wrap_secret: empty secret".into()));
        }
        let d = self.cdir()?;
        // 64 ephemeral public + 12 nonce + 16 tag of overhead; the slack absorbs
        // any future framing without a second call.
        let mut out = vec![0u8; secret.len() + 128];
        let mut n = 0usize;
        let rc = serialised(|| unsafe {
            tzdk_wrap_secret(
                d.as_ptr(),
                secret.as_ptr(),
                secret.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut n,
            )
        })?;
        if rc != TZDK_OK {
            return Err(err(rc, "wrap_secret"));
        }
        out.truncate(n);
        Ok(out)
    }

    fn unwrap_secret(&self, ciphertext: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let d = self.cdir()?;
        // Plaintext is always shorter than the ciphertext, which carries the
        // ephemeral public key, nonce and tag.
        let mut out = zeroize::Zeroizing::new(vec![0u8; ciphertext.len()]);
        let mut n = 0usize;
        let rc = serialised(|| unsafe {
            tzdk_unwrap_secret(
                d.as_ptr(),
                ciphertext.as_ptr(),
                ciphertext.len(),
                out.as_mut_ptr(),
                out.len(),
                &mut n,
            )
        })?;
        if rc != TZDK_OK {
            return Err(err(rc, "unwrap_secret"));
        }
        out.truncate(n);
        Ok(out)
    }

    fn attest(&self) -> Result<Attestation> {
        // The SEP has no PCRs and issues no quote, so there is nothing honest to
        // return here. Claiming otherwise would put a false assurance claim into
        // whatever ledger records it.
        Err(DeviceKeyError::AttestationUnsupported)
    }
}

/// Raw `x ‖ y` of the key-agreement public half — what a peer needs to wrap a
/// secret to this device without holding the device key.
pub fn agreement_public_key(label: &str) -> Result<DevicePublicKey> {
    let d = c_dir(&dir_for(label))?;
    let mut out = [0u8; 64];
    let rc = serialised(|| unsafe { tzdk_agreement_public_key(d.as_ptr(), out.as_mut_ptr()) })?;
    if rc != TZDK_OK {
        return Err(err(rc, "agreement_public_key"));
    }
    Ok(out)
}

pub fn open(label: &str) -> Result<Box<dyn DeviceKey>> {
    let dir = dir_for(label);
    let d = c_dir(&dir)?;
    // Prove the enclave answers before handing back a usable-looking key. The
    // failure this replaces was precisely a key that looked fine and was not.
    let rc = answered("open", move || unsafe { tzdk_selftest(d.as_ptr()) })?;
    if rc != TZDK_OK {
        return Err(err(rc, "open"));
    }
    Ok(Box::new(SeKey {
        label: label.to_string(),
        dir,
    }))
}

/// Create a device key. `require_user_presence` gates every private-key use
/// behind Touch ID or the passcode — right for a wallet, wrong for a headless
/// daemon, where the prompt has nobody to answer it.
pub fn create_with_presence(
    label: &str,
    require_user_presence: bool,
) -> Result<Box<dyn DeviceKey>> {
    probe()?;
    let dir = dir_for(label);
    let d = c_dir(&dir)?;
    let presence = i32::from(require_user_presence);
    let rc = answered("create", move || unsafe {
        tzdk_create(d.as_ptr(), presence)
    })?;
    if rc == TZDK_ERR_BADARG {
        return Err(DeviceKeyError::Enclave(format!(
            "create: a key already exists for {label:?}; delete it explicitly if you \
             intend to discard whatever is wrapped to it"
        )));
    }
    if rc != TZDK_OK {
        return Err(err(rc, "create"));
    }
    open(label)
}

/// Biometry-gated by default, because the common caller is a wallet key and a
/// key that signs without user presence should be an explicit choice rather
/// than something you get by not thinking about it. Daemons call
/// [`create_with_presence`] with `false`.
pub fn create(label: &str) -> Result<Box<dyn DeviceKey>> {
    create_with_presence(label, true)
}

pub fn delete(label: &str) -> Result<()> {
    let d = c_dir(&dir_for(label))?;
    let rc = serialised(|| unsafe { tzdk_delete(d.as_ptr()) })?;
    if rc != TZDK_OK {
        return Err(err(rc, "delete"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each test gets its own key root, so they neither collide nor touch the
    /// real one under ~/Library. `TENZRO_DEVICE_KEY_DIR` is process-wide, so
    /// these must not run concurrently within one process — hence the mutex.
    fn with_root<T>(name: &str, f: impl FnOnce(&str) -> T) -> T {
        use std::sync::Mutex;
        static LOCK: Mutex<()> = Mutex::new(());
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let root = std::env::temp_dir().join(format!("tzdk-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // SAFETY: guarded by LOCK above, so no other thread in this process is
        // reading or writing the environment concurrently.
        unsafe { std::env::set_var("TENZRO_DEVICE_KEY_DIR", &root) };
        let label = format!("test-{name}");
        let out = f(&label);
        let _ = std::fs::remove_dir_all(&root);
        unsafe { std::env::remove_var("TENZRO_DEVICE_KEY_DIR") };
        out
    }

    #[test]
    fn every_enclave_path_is_safe_to_call_from_many_threads_at_once() {
        with_root("concurrent", |label| {
            let key = create_with_presence(label, false).expect("create");
            let pk = key.public_key().expect("public key");
            let key: std::sync::Arc<dyn DeviceKey> = std::sync::Arc::from(key);
            let mut joins = Vec::new();
            for i in 0..8u8 {
                let key = key.clone();
                joins.push(std::thread::spawn(move || {
                    for round in 0..3u8 {
                        let h = [i.wrapping_mul(31).wrapping_add(round); 32];
                        let sig = key.sign_prehash(&h).expect("sign");
                        assert_eq!(sig.len(), 64);
                        let secret = [i; 24];
                        let wrapped = key.wrap_secret(&secret).expect("wrap");
                        assert_eq!(
                            &key.unwrap_secret(&wrapped).expect("unwrap")[..],
                            &secret[..]
                        );
                        key.public_key().expect("public key");
                        agreement_public_key(key.label()).expect("agreement key");
                        agreement_public_key_sec1(key.label()).expect("sec1 agreement key");
                    }
                }));
            }
            for j in joins {
                j.join().expect("a worker panicked");
            }
            assert_eq!(key.public_key().expect("public key"), pk);
        });
    }

    #[test]
    fn enclave_is_present() {
        assert!(available(), "these tests require a Secure Enclave");
    }

    /// The regression this whole change exists for: the public key must survive
    /// a reopen. Under the old backend it changed on every process start.
    #[test]
    fn public_key_is_stable_across_reopen() {
        with_root("stable", |label| {
            let a = create_with_presence(label, false)
                .expect("create")
                .public_key()
                .unwrap();
            let b = open(label).expect("reopen").public_key().unwrap();
            assert_eq!(a, b, "public key changed across reopen");
        });
    }

    #[test]
    fn wrapped_secret_survives_reopen() {
        with_root("wrap", |label| {
            let secret = b"keystore-password";
            let ct = create_with_presence(label, false)
                .unwrap()
                .wrap_secret(secret)
                .unwrap();
            // Reopening is the part that used to be impossible.
            let got = open(label).unwrap().unwrap_secret(&ct).unwrap();
            assert_eq!(&got[..], secret);
        });
    }

    #[test]
    fn tampered_ciphertext_is_refused() {
        with_root("tamper", |label| {
            let k = create_with_presence(label, false).unwrap();
            let mut ct = k.wrap_secret(b"a-secret-worth-protecting").unwrap();
            let last = ct.len() - 1;
            ct[last] ^= 0xff; // corrupt the GCM tag
            assert!(
                k.unwrap_secret(&ct).is_err(),
                "AES-GCM accepted a tampered ciphertext"
            );
        });
    }

    /// Creating over an existing key would orphan every secret wrapped to it.
    #[test]
    fn create_refuses_to_clobber() {
        with_root("clobber", |label| {
            create_with_presence(label, false).unwrap();
            assert!(create_with_presence(label, false).is_err());
        });
    }

    #[test]
    fn open_missing_key_is_not_found() {
        with_root("missing", |label| {
            assert!(matches!(open(label), Err(DeviceKeyError::NotFound(_))));
        });
    }

    #[test]
    fn delete_is_idempotent_and_actually_deletes() {
        with_root("delete", |label| {
            create_with_presence(label, false).unwrap();
            delete(label).expect("first delete");
            delete(label).expect("second delete should be a no-op");
            assert!(open(label).is_err(), "key still readable after delete");
        });
    }

    /// The identity binding is what stops a peer being steered onto someone
    /// else's agreement key, so verify it end to end with a real P-256 check.
    #[test]
    fn identity_binding_verifies_and_is_bound_to_this_agreement_key() {
        with_root("identity", |label| {
            create_with_presence(label, false).unwrap();
            let id = identity(label).unwrap();

            assert_eq!(id.signing, open(label).unwrap().public_key().unwrap());
            assert_eq!(id.agreement, agreement_public_key(label).unwrap());
            assert_ne!(id.signing, id.agreement, "the two keys must be distinct");

            // Independently verify with the p256 crate rather than trusting the
            // shim to mark its own homework.
            use p256::ecdsa::signature::Verifier;
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(&id.signing);
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).expect("sec1 pubkey");
            let sig = p256::ecdsa::Signature::from_slice(&id.binding).expect("r||s");
            vk.verify(&id.binding_message(), &sig)
                .expect("binding must verify");

            // And it must not verify over some other agreement key.
            let mut forged = id.clone();
            forged.agreement[0] ^= 0xff;
            assert!(vk.verify(&forged.binding_message(), &sig).is_err());
        });
    }

    #[test]
    fn signature_is_ecdsa_over_the_given_prehash() {
        with_root("sign", |label| {
            let k = create_with_presence(label, false).unwrap();
            let pubk = k.public_key().unwrap();
            let msg = b"tenzro attestation payload";
            let digest: [u8; 32] = {
                use sha2::{Digest, Sha256};
                Sha256::digest(msg).into()
            };
            let sig = k.sign_prehash(&digest).unwrap();

            use p256::ecdsa::signature::Verifier;
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(&pubk);
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).unwrap();
            let s = p256::ecdsa::Signature::from_slice(&sig).unwrap();
            // Verifying the MESSAGE (not the digest) proves the enclave signed
            // SHA-256(msg) and did not re-hash it — i.e. this interoperates with
            // any standard ECDSA verifier.
            vk.verify(msg, &s)
                .expect("signature must verify as plain ECDSA-P256-SHA256");
        });
    }

    /// End to end on real hardware: seal to (enclave + recovery code), then open
    /// with the enclave. This is the path a node actually takes.
    #[test]
    fn enclave_opens_a_multi_recipient_envelope() {
        use crate::envelope::{Envelope, EnvelopeBuilder, RecoveryKey};
        with_root("env-hw", |label| {
            create_with_presence(label, false).unwrap();
            let hw = EnclaveDecapsulator::open(label).expect("enclave recipient");
            let rec = RecoveryKey::from_ikm(&[0x5a; 32]).unwrap();

            let sealed = EnvelopeBuilder::new(1)
                .with_hardware(hw.recipient().clone())
                .unwrap()
                .with_recovery(rec.recipient().clone())
                .unwrap()
                .seal(b"node signing seed")
                .unwrap();

            let e = Envelope::parse(&sealed).unwrap();
            let (pt, _) = e
                .open(&hw)
                .expect("the Secure Enclave must open its own stanza");
            assert_eq!(&pt[..], b"node signing seed");
        });
    }

    /// The whole reason this exists: destroy the enclave key and the secret is
    /// still recoverable. Under single-recipient wrapping this is unrecoverable.
    #[test]
    fn secret_survives_destruction_of_the_enclave_key() {
        use crate::envelope::{Envelope, EnvelopeBuilder, RecoveryKey};
        with_root("env-loss", |label| {
            create_with_presence(label, false).unwrap();
            let hw = EnclaveDecapsulator::open(label).unwrap();
            let rec = RecoveryKey::from_ikm(&[0x21; 32]).unwrap();
            let sealed = EnvelopeBuilder::new(1)
                .with_hardware(hw.recipient().clone())
                .unwrap()
                .with_recovery(rec.recipient().clone())
                .unwrap()
                .seal(b"ml-dsa-65 seed")
                .unwrap();

            // Simulate a dead logic board: the enclave blobs are gone for good.
            delete(label).unwrap();
            drop(hw);
            assert!(open(label).is_err(), "enclave key should be gone");

            let e = Envelope::parse(&sealed).unwrap();
            let (pt, _) = e.open(&rec).expect("recovery must survive enclave loss");
            assert_eq!(&pt[..], b"ml-dsa-65 seed");
        });
    }

    /// A software ECDH and the enclave's ECDH must agree, or the envelope would
    /// be sealable but not openable. Catches x-vs-full-point and padding bugs.
    #[test]
    fn enclave_ecdh_matches_software_ecdh() {
        use crate::envelope::Decapsulator;
        with_root("ecdh", |label| {
            create_with_presence(label, false).unwrap();
            let hw = EnclaveDecapsulator::open(label).unwrap();

            let eph = <p256::ecdh::EphemeralSecret as p256::elliptic_curve::Generate>::generate();
            let enc = eph.public_key().to_sec1_bytes().to_vec();
            assert_eq!(enc.len(), 65, "HPKE requires uncompressed SEC1");

            let from_enclave = hw.raw_dh(&enc).expect("enclave ecdh");
            let pk_hw = p256::PublicKey::from_sec1_bytes(hw.recipient().public_key()).unwrap();
            let from_software = eph.diffie_hellman(&pk_hw);

            assert_eq!(
                &from_enclave[..],
                from_software.raw_secret_bytes().as_slice(),
                "enclave and software ECDH disagree"
            );
            assert_eq!(from_enclave.len(), 32, "must be the x-coordinate only");
        });
    }

    /// A label must never be able to steer writes out of the key root.
    #[test]
    fn traversal_labels_cannot_escape_the_root() {
        with_root("traversal", |_| {
            let root = std::env::var_os("TENZRO_DEVICE_KEY_DIR")
                .map(PathBuf::from)
                .unwrap();
            for evil in ["../../etc/passwd", "..", "a/../../b", "/tmp/absolute"] {
                assert!(
                    dir_for(evil).starts_with(&root),
                    "{evil:?} escaped the key root"
                );
            }
        });
    }

    /// The enclave derivation root derives the same key for a label every
    /// time it is opened, and different keys for different labels.
    #[test]
    fn the_enclave_root_derives_every_key_kind_deterministically() {
        use crate::derive::{DerivationRoot, DeriveBackend};
        with_root("derive", |_| {
            let r1 = DerivationRoot::open_or_create().expect("enclave root");
            let r2 = DerivationRoot::open_or_create().expect("reopened enclave root");
            assert_eq!(r1.backend(), DeriveBackend::SecureEnclave);
            let l = "tenzro/test/kinds";
            let e = |r: &DerivationRoot| r.with_ed25519(l, |k| k.public_key()).unwrap();
            let x = |r: &DerivationRoot| r.with_x25519(l, |k| k.public_key()).unwrap();
            let m = |r: &DerivationRoot| r.with_ml_dsa65(l, |k| k.verifying_key()).unwrap();
            assert_eq!(e(&r1), e(&r2));
            assert_eq!(x(&r1), x(&r2));
            assert_eq!(m(&r1), m(&r2));
            let other = r1
                .with_ed25519("tenzro/test/other", |k| k.public_key())
                .unwrap();
            assert_ne!(other, e(&r1));
        });
    }

    /// Wall-clock time of one enclave derivation plus one use of the derived
    /// key, for each key kind. `TENZRO_TEST_ENCLAVE_RUNS` sets the sample
    /// count (default 200); the result is printed as `LATENCY <kind> ...`.
    #[test]
    #[ignore = "timing run; prints latencies"]
    fn enclave_latency_of_one_derivation_and_use_per_key_kind() {
        use crate::derive::DerivationRoot;
        with_root("latency", |_| {
            let runs: usize = std::env::var("TENZRO_TEST_ENCLAVE_RUNS")
                .map(|v| v.parse().unwrap())
                .unwrap_or(200);
            let root = DerivationRoot::open_or_create().expect("enclave root");
            let l = "tenzro/test/latency";
            let msg = b"tenzro latency probe";
            let peer = root
                .with_x25519("tenzro/test/peer", |k| k.public_key())
                .unwrap();
            let time = |kind: &str, op: &dyn Fn()| {
                let mut ms: Vec<f64> = (0..runs)
                    .map(|_| {
                        let start = std::time::Instant::now();
                        op();
                        start.elapsed().as_secs_f64() * 1e3
                    })
                    .collect();
                ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
                let rank = |p: f64| ms[((p * runs as f64).ceil() as usize).max(1) - 1];
                println!(
                    "LATENCY {kind} runs={runs} p50={:.2}ms p99={:.2}ms min={:.2}ms max={:.2}ms",
                    rank(0.50),
                    rank(0.99),
                    ms[0],
                    ms[runs - 1]
                );
            };
            time("ed25519-derive+sign", &|| {
                root.with_ed25519(l, |k| k.sign(msg)).unwrap();
            });
            time("x25519-derive+dh", &|| {
                root.with_x25519(l, |k| k.diffie_hellman(&peer).unwrap())
                    .unwrap();
            });
            time("ml-dsa-65-derive+sign", &|| {
                root.with_ml_dsa65(l, |k| k.sign(b"tenzro/test", msg))
                    .unwrap();
            });
        });
    }
}

// ---------------------------------------------------------------------------
// Envelope integration
// ---------------------------------------------------------------------------

/// SEC1 uncompressed (65 B, with the `0x04` prefix) agreement public key.
///
/// HPKE's `SerializePublicKey` for P-256 is uncompressed SEC1, and both `enc`
/// and `pkRm` feed the KEM context — so the 64-byte form returned by
/// [`agreement_public_key`] is **not** interchangeable here. Using it silently
/// derives a different shared secret from every peer.
pub fn agreement_public_key_sec1(label: &str) -> Result<[u8; 65]> {
    let d = c_dir(&dir_for(label))?;
    let mut out = [0u8; 65];
    let rc =
        serialised(|| unsafe { tzdk_agreement_public_key_sec1(d.as_ptr(), out.as_mut_ptr()) })?;
    if rc != TZDK_OK {
        return Err(err(rc, "agreement_public_key_sec1"));
    }
    Ok(out)
}

/// This device's enclave key, as an envelope recipient.
///
/// The private half never leaves the Secure Enclave; the only operation exposed
/// is a single raw ECDH, which is all HPKE decapsulation actually requires.
pub struct EnclaveDecapsulator {
    dir: PathBuf,
    recipient: crate::envelope::Recipient,
}

impl EnclaveDecapsulator {
    pub fn open(label: &str) -> Result<Self> {
        let pk = agreement_public_key_sec1(label)?;
        let recipient = crate::envelope::Recipient::new(
            crate::hpke::KemId::DhkemP256,
            &pk,
            crate::envelope::Domain::Hardware,
        )
        .map_err(|e| DeviceKeyError::Enclave(format!("enclave recipient: {e}")))?;
        Ok(Self {
            dir: dir_for(label),
            recipient,
        })
    }

    pub fn recipient(&self) -> &crate::envelope::Recipient {
        &self.recipient
    }
}

impl crate::envelope::Decapsulator for EnclaveDecapsulator {
    fn recipient(&self) -> &crate::envelope::Recipient {
        &self.recipient
    }

    fn raw_dh(
        &self,
        peer_enc: &[u8],
    ) -> std::result::Result<zeroize::Zeroizing<[u8; 32]>, crate::envelope::EnvelopeError> {
        use crate::envelope::EnvelopeError;
        if peer_enc.len() != 65 {
            return Err(EnvelopeError::Malformed("p256 enc must be 65 bytes"));
        }
        let d = c_dir(&self.dir).map_err(|_| EnvelopeError::BadRecipientKey)?;
        let mut out = [0u8; 32];
        let rc = serialised(|| unsafe {
            tzdk_ecdh(
                d.as_ptr(),
                peer_enc.as_ptr(),
                peer_enc.len(),
                out.as_mut_ptr(),
            )
        })
        .map_err(|_| EnvelopeError::BadRecipientKey)?;
        if rc != TZDK_OK {
            return Err(EnvelopeError::BadRecipientKey);
        }
        Ok(zeroize::Zeroizing::new(out))
    }
}

/// The enclave key agreement key of the hidden derivation root
/// . It lives in
/// [`crate::derive::HIDDEN_ROOT_DIR`], which no label addresses, and this
/// type performs one raw ECDH with it and nothing else: there is no function
/// that reads its public half, so no value that reveals its scalar to a
/// quantum computer is ever stored or sent. The signing key the shim creates
/// beside it is never used.
pub(crate) struct HiddenRootKey {
    dir: PathBuf,
}

impl HiddenRootKey {
    fn dir() -> PathBuf {
        key_root().join(crate::derive::HIDDEN_ROOT_DIR)
    }

    /// Whether this machine has a hidden root.
    pub(crate) fn exists() -> bool {
        Self::dir().join("agree.key").exists()
    }

    /// Creates the hidden root in the enclave, with no user-presence gate:
    /// the node derives keys unattended.
    pub(crate) fn create() -> Result<()> {
        probe()?;
        // The shim makes the directory, owner-only.
        let d = c_dir(&Self::dir())?;
        let rc = answered("create hidden root", move || unsafe {
            tzdk_create(d.as_ptr(), 0)
        })?;
        if rc != TZDK_OK {
            return Err(err(rc, "create hidden root"));
        }
        Ok(())
    }

    pub(crate) fn open() -> Result<Self> {
        if !Self::exists() {
            return Err(DeviceKeyError::NotFound(
                "the hidden derivation root".into(),
            ));
        }
        Ok(Self { dir: Self::dir() })
    }
}

impl crate::derive::EnclaveAgreement for HiddenRootKey {
    fn raw_dh(&self, peer: &[u8; 65]) -> Result<zeroize::Zeroizing<[u8; 32]>> {
        let d = c_dir(&self.dir)?;
        let peer = *peer;
        let (rc, out) = answered("hidden root agreement", move || {
            let mut out = zeroize::Zeroizing::new([0u8; 32]);
            let rc = unsafe { tzdk_ecdh(d.as_ptr(), peer.as_ptr(), peer.len(), out.as_mut_ptr()) };
            (rc, out)
        })?;
        if rc != TZDK_OK {
            return Err(err(rc, "hidden root agreement"));
        }
        Ok(out)
    }
}
