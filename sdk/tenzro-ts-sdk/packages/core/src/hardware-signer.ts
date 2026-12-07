/**
 * The one way this SDK gets a machine signing key.
 *
 * - Node.js: the optional native module `@tenzro/device-key` drives the TPM
 *   2.0 (Linux `/dev/tpmrm0`, Windows TBS) or the Apple Secure Enclave. Its
 *   `AccountKey` is the ML-DSA-65 key that signs as Tenzro authority; its
 *   `DeviceKey` is the hardware P-256 key, used for attestation evidence and
 *   for ES256 in external protocols (DPoP, HTTP message signatures). Neither
 *   exports a private key.
 * - Browsers and other hosts: the key lives in the user's wallet (the open
 *   wallet window or the injected provider), never in this SDK.
 * - Neither: {@link openHardwareSigner} throws. There is no software key.
 */

import { SignerError, type Signer, type SignerKind, type SignerSignature, type SignContext } from "./signer";
import { SIGNATURE_PREFIX, type AccountSignatureLegs, type AccountSigner } from "./wallet";

/**
 * Attestation evidence from the key's hardware: the vendor's classical
 * format (TPM quote, enclave binding). Evidence, not authority.
 */
export interface HardwareAttestation {
  backend: string;
  evidence: Uint8Array;
  /** Uncompressed SEC1 P-256 public key (65 bytes) the evidence is about. */
  publicKey: Uint8Array;
}

/** Shape of the native `AccountKey` class (see `native/index.d.ts`). */
interface NativeAccountKey {
  readonly backend: "tpm" | "secure-enclave";
  publicKey(): Uint8Array;
  sign(representative: Uint8Array): Promise<Uint8Array>;
}

/** Shape of the native `DeviceKey` class (see `native/index.d.ts`). */
interface NativeDeviceKey {
  readonly backend: "tpm" | "secure-enclave";
  readonly label: string;
  publicKey(): Uint8Array;
  signDigest(digest: Uint8Array): Promise<Uint8Array>;
  attest(): Promise<HardwareAttestation>;
}

interface NativeModule {
  platformBackend(): "tpm" | "secure-enclave" | null;
  AccountKey: { open(label: string): NativeAccountKey };
  DeviceKey: { open(label: string): NativeDeviceKey };
}

const NO_HARDWARE =
  "no hardware signer is available: Node.js needs the optional @tenzro/device-key " +
  "module (npm install @tenzro/device-key) and a TPM 2.0 or Secure Enclave; a browser signs in the user's wallet. " +
  "There is no software-key fallback";

function loadNative(): NativeModule | undefined {
  if (typeof process === "undefined" || !process.versions?.node) return undefined;
  try {
    // Plain require so bundlers for the browser leave it alone.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    return require("@tenzro/device-key") as NativeModule;
  } catch {
    return undefined;
  }
}

/**
 * The account signer of this machine's TPM or Secure Enclave: the ML-DSA-65
 * `AccountKey` signs as authority; the P-256 `DeviceKey` supplies attestation
 * and external-protocol signatures only.
 */
export class HardwareKeySigner implements Signer, AccountSigner {
  private constructor(
    private readonly account: NativeAccountKey,
    private readonly device: NativeDeviceKey,
  ) {}

  /** @internal Only {@link openHardwareSigner} constructs one. */
  static fromNative(account: NativeAccountKey, device: NativeDeviceKey): HardwareKeySigner {
    return new HardwareKeySigner(account, device);
  }

  describe(): SignerKind {
    if (this.device.backend === "secure-enclave") {
      return { kind: "tee", backend: "apple-secure-enclave" };
    }
    const tpm = typeof process !== "undefined" && process.platform === "win32" ? "windows-tpm" : "linux-tpm";
    return { kind: "tee", backend: tpm };
  }

  get label(): string {
    return this.device.label;
  }

  /** The ML-DSA-65 verifying key (1952 bytes) that names the account. */
  mlDsaPublicKey(): Uint8Array {
    return new Uint8Array(this.account.publicKey());
  }

  /** The ML-DSA-65 signature over `mPrime`; the hardware key has no SLH-DSA leg. */
  async signAccount(mPrime: Uint8Array): Promise<AccountSignatureLegs> {
    return { mlDsa: new Uint8Array(await this.account.sign(mPrime)) };
  }

  /**
   * The hardware P-256 public key, `x || y` (64 bytes), for external
   * protocols (DPoP, HTTP message signatures). Not a Tenzro account key.
   */
  externalPublicKey(): Uint8Array {
    return new Uint8Array(this.device.publicKey()).subarray(1, 65);
  }

  /** {@link externalPublicKey} as a JWK, for DPoP proofs and DID documents. */
  externalPublicKeyJwk(): { kty: "EC"; crv: "P-256"; x: string; y: string } {
    const pk = new Uint8Array(this.device.publicKey());
    return { kty: "EC", crv: "P-256", x: b64url(pk.subarray(1, 33)), y: b64url(pk.subarray(33, 65)) };
  }

  /**
   * ES256 over `data` for an external protocol that fixes that format: raw
   * low-S `r || s` (64 bytes) over `SHA-256(data)`. It is never Tenzro
   * authority: `data` that begins with the Tenzro signature prefix is refused.
   */
  async signExternal(data: Uint8Array): Promise<Uint8Array> {
    if (startsWith(data, SIGNATURE_PREFIX)) {
      throw new SignerError("domain-tag-mismatch", "the P-256 key does not sign Tenzro signature input");
    }
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", data as BufferSource));
    return new Uint8Array(await this.device.signDigest(digest));
  }

  /** ES256 over a 32-byte digest for external protocols (see {@link signExternal}); `bytes` is raw low-S `r || s`. */
  async sign(hash: Uint8Array, _context?: SignContext): Promise<SignerSignature> {
    if (hash.length !== 32) {
      throw new SignerError("authentication-failed", `expected 32-byte hash, got ${hash.length}`);
    }
    const sig = await this.device.signDigest(hash);
    return { bytes: new Uint8Array(sig), aux: new Uint8Array(0) };
  }

  /** The hardware's attestation evidence for the P-256 key: evidence, not authority. */
  async attest(): Promise<HardwareAttestation> {
    const a = await this.device.attest();
    return { backend: a.backend, evidence: new Uint8Array(a.evidence), publicKey: new Uint8Array(a.publicKey) };
  }
}

export interface OpenHardwareSignerOptions {
  /** Key label in the TPM or Secure Enclave. */
  label: string;
}

/**
 * Open the hardware signer for this host, or throw `backend-unavailable`.
 * Node.js uses the TPM or Secure Enclave.
 */
export function openHardwareSigner(options: OpenHardwareSignerOptions): HardwareKeySigner {
  const native = loadNative();
  if (native && native.platformBackend() !== null) {
    try {
      return HardwareKeySigner.fromNative(native.AccountKey.open(options.label), native.DeviceKey.open(options.label));
    } catch (e) {
      throw new SignerError("backend-unavailable", (e as Error).message);
    }
  }
  throw new SignerError("backend-unavailable", NO_HARDWARE);
}

function startsWith(data: Uint8Array, prefix: Uint8Array): boolean {
  if (data.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) if (data[i] !== prefix[i]) return false;
  return true;
}

function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
