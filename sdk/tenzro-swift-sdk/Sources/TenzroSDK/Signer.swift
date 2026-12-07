import Crypto
import Foundation

/// The signature format Tenzro accounts sign with: ML-DSA-65 over the message
/// representative `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)`,
/// where `ctx` names the protocol the signature is for, so a signature made
/// for one context does not verify under another. `Label` is also the FIPS 204
/// context string the signature is made under. An account's address derives
/// from its ML-DSA-65 key alone.
public enum AccountSigning {
    static let prefix = Data("TenzroSignature2026".utf8)
    /// The label of the ML-DSA-65 scheme; also its FIPS 204 context string.
    public static let label = "TENZRO-MLDSA65-SHA512"
    /// The size of an ML-DSA-65 verifying key.
    public static let publicKeySize = 1952
    /// The size of an ML-DSA-65 signature.
    public static let signatureSize = 3309

    /// The message representative `M'` of `message` under `context`.
    public static func messageRepresentative(context: String, message: Data) throws -> Data {
        let ctx = Data(context.utf8)
        guard ctx.count <= 255 else { throw TenzroError.invalidArgument("a context is at most 255 bytes") }
        var m = prefix + Data(label.utf8)
        m.append(UInt8(ctx.count))
        m.append(ctx)
        m.append(contentsOf: SHA512.hash(data: message))
        return m
    }

    /// The account address of an ML-DSA-65 key, `0x`-prefixed hex:
    /// `SHA-256("tenzro/account" || 0x03 || key)[..20]`.
    public static func accountAddress(publicKey: Data) throws -> String {
        guard publicKey.count == publicKeySize else {
            throw TenzroError.invalidArgument("an ML-DSA-65 key is \(publicKeySize) bytes")
        }
        var pre = Data("tenzro/account".utf8)
        pre.append(0x03)
        pre.append(publicKey)
        return "0x" + SHA256.hash(data: pre).prefix(20).map { String(format: "%02x", $0) }.joined()
    }

    /// Whether `signature` is the ML-DSA-65 signature of `publicKey` over `message` under `context`.
    public static func verify(publicKey: Data, context: String, message: Data, signature: Data) -> Bool {
        guard publicKey.count == publicKeySize, signature.count == signatureSize,
              let key = try? MLDSA65.PublicKey(rawRepresentation: publicKey),
              let m = try? messageRepresentative(context: context, message: message)
        else { return false }
        return key.isValidSignature(signature, for: m, context: Data(label.utf8))
    }
}

/// An account signature: the ML-DSA-65 signature and, on a root object, the SLH-DSA-SHAKE-192s one.
public struct AccountSignature: Sendable, Equatable {
    /// The ML-DSA-65 signature over `M'` (3309 bytes).
    public let mlDsa: Data
    /// The SLH-DSA-SHAKE-192s signature (16224 bytes), when the object needs one.
    public let slhDsa: Data?

    public init(mlDsa: Data, slhDsa: Data? = nil) {
        self.mlDsa = mlDsa
        self.slhDsa = slhDsa
    }

    /// The wire form: `{"ml_dsa":"hex"[,"slh_dsa":"hex"]}`.
    public func json() -> String {
        func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
        var out = "{\"ml_dsa\":\"\(hex(mlDsa))\""
        if let slhDsa { out += ",\"slh_dsa\":\"\(hex(slhDsa))\"" }
        return out + "}"
    }
}

/// A key that signs for a Tenzro account.
public protocol TenzroSigner: Sendable {
    /// The account's ML-DSA-65 public key (1952 bytes).
    var publicKey: Data { get }
    /// Signs `message` for `context`. May prompt the user (biometrics).
    func sign(context: String, message: Data) async throws -> AccountSignature
}

extension TenzroSigner {
    /// The account address the key derives.
    public func address() throws -> String { try AccountSigning.accountAddress(publicKey: publicKey) }
}

/// An ML-DSA-65 account key held in software. For tests and for keys a caller
/// already keeps safe; derive its seed from a passkey's PRF output or unseal it
/// from hardware, so the passkey or enclave only unlocks the key.
public struct SoftwareMlDsaSigner: TenzroSigner {
    let key: MLDSA65.PrivateKey

    /// A signer over `key`.
    public init(key: MLDSA65.PrivateKey) { self.key = key }

    /// A signer over the key of the 32-byte `seed`.
    public init(seed: Data) throws {
        key = try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil)
    }

    public var publicKey: Data { key.publicKey.rawRepresentation }

    public func sign(context: String, message: Data) async throws -> AccountSignature {
        let m = try AccountSigning.messageRepresentative(context: context, message: message)
        return AccountSignature(mlDsa: try key.signature(for: m, context: Data(AccountSigning.label.utf8)))
    }
}
