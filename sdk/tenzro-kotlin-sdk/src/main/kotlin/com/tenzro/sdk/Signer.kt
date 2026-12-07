package com.tenzro.sdk

import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.MLDSASigner
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * The signature format Tenzro accounts sign with: ML-DSA-65 over the message representative
 * `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)`, where `ctx` names the protocol the
 * signature is for, so a signature made for one context does not verify under another. `Label` is
 * also the FIPS 204 context string the signature is made under. An account's address derives from
 * its ML-DSA-65 key alone.
 */
object AccountSigning {
    private val PREFIX = "TenzroSignature2026".toByteArray(Charsets.US_ASCII)

    /** The label of the ML-DSA-65 scheme; also its FIPS 204 context string. */
    const val LABEL = "TENZRO-MLDSA65-SHA512"
    private val LABEL_BYTES = LABEL.toByteArray(Charsets.US_ASCII)
    private val ACCOUNT_DOMAIN = "tenzro/account".toByteArray(Charsets.US_ASCII)

    /** The size of an ML-DSA-65 verifying key. */
    const val PUBLIC_KEY_SIZE = 1952

    /** The size of an ML-DSA-65 signature. */
    const val SIGNATURE_SIZE = 3309

    /** The message representative `M'` of [message] under [context]. */
    fun messageRepresentative(context: String, message: ByteArray): ByteArray {
        val ctx = context.toByteArray(Charsets.US_ASCII)
        require(ctx.size <= 255) { "a context is at most 255 bytes" }
        val ph = MessageDigest.getInstance("SHA-512").digest(message)
        return PREFIX + LABEL_BYTES + byteArrayOf(ctx.size.toByte()) + ctx + ph
    }

    /** The account address of an ML-DSA-65 key, `0x`-prefixed hex: `SHA-256("tenzro/account" || 0x03 || key)[..20]`. */
    fun accountAddress(publicKey: ByteArray): String {
        require(publicKey.size == PUBLIC_KEY_SIZE) { "an ML-DSA-65 key is $PUBLIC_KEY_SIZE bytes" }
        val h = MessageDigest.getInstance("SHA-256").digest(ACCOUNT_DOMAIN + byteArrayOf(0x03) + publicKey)
        return "0x" + h.copyOf(20).joinToString("") { "%02x".format(it) }
    }

    /** Whether [signature] is the ML-DSA-65 signature of [publicKey] over [message] under [context]. */
    fun verify(publicKey: ByteArray, context: String, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != PUBLIC_KEY_SIZE || signature.size != SIGNATURE_SIZE) return false
        return verifyRaw(publicKey, LABEL_BYTES, messageRepresentative(context, message), signature)
    }

    /** ML-DSA-65 verification of [message] under the FIPS 204 context [fipsContext]. */
    internal fun verifyRaw(publicKey: ByteArray, fipsContext: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        val v = MLDSASigner()
        v.init(false, ParametersWithContext(MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKey), fipsContext))
        v.update(message, 0, message.size)
        return v.verifySignature(signature)
    }
}

/** An account signature: the ML-DSA-65 signature and, on a root object, the SLH-DSA-SHAKE-192s one. */
class AccountSignature(
    /** The ML-DSA-65 signature over `M'` (3309 bytes). */
    val mlDsa: ByteArray,
    /** The SLH-DSA-SHAKE-192s signature (16224 bytes), when the object needs one. */
    val slhDsa: ByteArray? = null,
) {
    /** The wire form: `{"ml_dsa":"hex"[,"slh_dsa":"hex"]}`. */
    fun json(): String {
        fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
        return buildString {
            append("{\"ml_dsa\":\"").append(hex(mlDsa)).append('"')
            if (slhDsa != null) append(",\"slh_dsa\":\"").append(hex(slhDsa)).append('"')
            append('}')
        }
    }
}

/** A key that signs for a Tenzro account. */
interface TenzroSigner {
    /** The account's ML-DSA-65 public key (1952 bytes). */
    val publicKey: ByteArray

    /** The account address the key derives. */
    val address: String get() = AccountSigning.accountAddress(publicKey)

    /** Signs [message] for [context]. */
    fun sign(context: String, message: ByteArray): AccountSignature
}

/**
 * An ML-DSA-65 account key held in software, made from a 32-byte seed. Derive the seed from a
 * passkey's PRF output or unseal it with a hardware key, so the passkey or the Keystore only
 * unlocks the key.
 */
class SoftwareMlDsaSigner(seed: ByteArray) : TenzroSigner {
    private val key: MLDSAPrivateKeyParameters

    init {
        require(seed.size == 32) { "an ML-DSA-65 seed is 32 bytes" }
        key = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, seed)
    }

    override val publicKey: ByteArray = key.publicKeyParameters.encoded

    override fun sign(context: String, message: ByteArray): AccountSignature {
        val m = AccountSigning.messageRepresentative(context, message)
        val s = MLDSASigner()
        s.init(true, ParametersWithContext(ParametersWithRandom(key, SecureRandom()), AccountSigning.LABEL.toByteArray(Charsets.US_ASCII)))
        s.update(m, 0, m.size)
        return AccountSignature(s.generateSignature())
    }
}
