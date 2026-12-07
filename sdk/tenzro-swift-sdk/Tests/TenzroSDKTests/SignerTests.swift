import Crypto
import Foundation
import Testing
@testable import TenzroSDK

/// The signature format and the software signer, held to the shared signing
/// vectors, `sdk/fixtures/signing/composite.txt`.
@Suite struct SignerTests {
    /// The vector file's lines, split on `|`, by their first field.
    static let lines: [String: [[String]]] = {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .appendingPathComponent("../../../fixtures/signing/composite.txt")
        let text = try! String(contentsOf: url, encoding: .utf8)
        var out: [String: [[String]]] = [:]
        for line in text.split(separator: "\n") where !line.hasPrefix("#") {
            let f = line.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
            out[f[0], default: []].append(Array(f.dropFirst()))
        }
        return out
    }()

    static func hex(_ s: String) -> Data {
        var out = Data()
        var it = s.makeIterator()
        while let a = it.next(), let b = it.next() { out.append(UInt8(String([a, b]), radix: 16)!) }
        return out
    }

    @Test func theRepresentativeMatchesEveryVector() throws {
        let cases = Self.lines["representative"]!
        #expect(!cases.isEmpty)
        for f in cases {
            #expect(try AccountSigning.messageRepresentative(context: f[0], message: Self.hex(f[1])) == Self.hex(f[2]))
        }
    }

    @Test func theAccountAddressMatchesEveryVector() throws {
        let cases = Self.lines["account"]!
        #expect(!cases.isEmpty)
        for f in cases {
            #expect(try AccountSigning.accountAddress(publicKey: Self.hex(f[0])) == "0x" + f[1].prefix(40))
        }
    }

    @Test func aKeyThatIsNotAnMlDsaKeyNamesNoAccount() {
        #expect(throws: TenzroError.self) { try AccountSigning.accountAddress(publicKey: Data(repeating: 1, count: 64)) }
    }

    /// The release keys of an update vector sign under their own context; one of its signatures is the
    /// ML-DSA-65 key's, made by another implementation, and verifies here.
    @Test func anMlDsaSignatureMadeElsewhereVerifies() throws {
        let vectors = Self.lines["update"]!
        #expect(!vectors.isEmpty)
        for f in vectors where f[5] == "ok" {
            let key = try MLDSA65.PublicKey(rawRepresentation: Self.hex(f[0]))
            let envelope = try JSONSerialization.jsonObject(with: Data(f[4].utf8)) as! [String: Any]
            let payload = Data(base64Encoded: envelope["payload"] as! String)!
            let message = Data("tenzro-update/3".utf8) + Data([10]) + Data("targets".utf8) + Data([10]) + payload
            let sigs = (envelope["signatures"] as! [[String: Any]]).map { Self.hex($0["sig"] as! String) }
                .filter { $0.count == AccountSigning.signatureSize }
            let context = Data("tenzro/update/ml-dsa".utf8)
            #expect(sigs.contains { key.isValidSignature($0, for: message, context: context) })
            #expect(!sigs.contains { key.isValidSignature($0, for: message, context: Data(AccountSigning.label.utf8)) })
        }
    }

    @Test func theSoftwareSignerMakesTheMlDsaSignatureOfItsAccount() async throws {
        let signer = try SoftwareMlDsaSigner(seed: Data(repeating: 7, count: 32))
        #expect(signer.publicKey.count == AccountSigning.publicKeySize)
        #expect(try signer.address() == AccountSigning.accountAddress(publicKey: signer.publicKey))
        let m = Data([1, 2, 3])
        let sig = try await signer.sign(context: "tenzro/signed-message", message: m)
        #expect(sig.slhDsa == nil)
        #expect(sig.mlDsa.count == AccountSigning.signatureSize)
        #expect(AccountSigning.verify(publicKey: signer.publicKey, context: "tenzro/signed-message", message: m, signature: sig.mlDsa))
        #expect(!AccountSigning.verify(publicKey: signer.publicKey, context: "tenzro/tx", message: m, signature: sig.mlDsa))
    }

    @Test func theSignatureJsonCarriesTheMlDsaLegAndOptionallyTheSlhDsaLeg() {
        #expect(AccountSignature(mlDsa: Data([1, 0xab])).json() == "{\"ml_dsa\":\"01ab\"}")
        #expect(AccountSignature(mlDsa: Data([1]), slhDsa: Data([2])).json() == "{\"ml_dsa\":\"01\",\"slh_dsa\":\"02\"}")
    }
}
