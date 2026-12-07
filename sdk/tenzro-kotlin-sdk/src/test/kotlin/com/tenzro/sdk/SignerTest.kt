package com.tenzro.sdk

import java.io.File
import java.security.MessageDigest
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The signature format and the software signer, held to the shared signing vectors. */
class SignerTest {
    /** The vector file's lines, split on `|`, by their first field. */
    private val lines: Map<String, List<List<String>>> =
        File("../fixtures/signing/composite.txt").readLines()
            .filter { !it.startsWith("#") && it.isNotEmpty() }
            .map { it.split("|") }
            .groupBy({ it[0] }, { it.drop(1) })

    private fun hex(s: String) = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    @Test
    fun `the representative matches every vector`() {
        val cases = lines.getValue("representative")
        assertTrue(cases.isNotEmpty())
        for (f in cases) {
            assertContentEquals(hex(f[2]), AccountSigning.messageRepresentative(f[0], hex(f[1])))
        }
    }

    @Test
    fun `the account address matches every vector`() {
        val cases = lines.getValue("account")
        assertTrue(cases.isNotEmpty())
        for (f in cases) {
            assertEquals("0x" + f[1].take(40), AccountSigning.accountAddress(hex(f[0])))
        }
    }

    @Test
    fun `a key that is not an ML-DSA-65 key names no account`() {
        assertFailsWith<IllegalArgumentException> { AccountSigning.accountAddress(ByteArray(64)) }
    }

    /** One of an update vector's signatures is the ML-DSA-65 release key's, made by another implementation. */
    @Test
    fun `an ML-DSA-65 signature made elsewhere verifies under its own context only`() {
        val vectors = lines.getValue("update").filter { it[5] == "ok" }
        assertTrue(vectors.isNotEmpty())
        for (f in vectors) {
            val key = hex(f[0])
            val payload = Base64.getDecoder().decode(Regex("\"payload\":\"([^\"]*)\"").find(f[4])!!.groupValues[1])
            val message = "tenzro-update/3\ntargets\n".toByteArray() + payload
            val sigs = Regex("\"sig\":\"([0-9a-f]*)\"").findAll(f[4]).map { hex(it.groupValues[1]) }
                .filter { it.size == AccountSigning.SIGNATURE_SIZE }.toList()
            assertTrue(sigs.any { AccountSigning.verifyRaw(key, "tenzro/update/ml-dsa".toByteArray(), message, it) })
            assertFalse(sigs.any { AccountSigning.verifyRaw(key, AccountSigning.LABEL.toByteArray(), message, it) })
        }
    }

    @Test
    fun `the software signer makes the ML-DSA-65 signature of its account`() {
        val signer = SoftwareMlDsaSigner(ByteArray(32) { 7 })
        assertEquals(AccountSigning.PUBLIC_KEY_SIZE, signer.publicKey.size)
        assertEquals(AccountSigning.accountAddress(signer.publicKey), signer.address)
        val m = byteArrayOf(1, 2, 3)
        val sig = signer.sign("tenzro/signed-message", m)
        assertNull(sig.slhDsa)
        assertEquals(AccountSigning.SIGNATURE_SIZE, sig.mlDsa.size)
        assertTrue(AccountSigning.verify(signer.publicKey, "tenzro/signed-message", m, sig.mlDsa))
        assertFalse(AccountSigning.verify(signer.publicKey, "tenzro/tx", m, sig.mlDsa))
    }

    @Test
    fun `the signature json carries the ML-DSA leg and optionally the SLH-DSA leg`() {
        assertEquals("{\"ml_dsa\":\"01ab\"}", AccountSignature(byteArrayOf(1, 0xab.toByte())).json())
        assertEquals("{\"ml_dsa\":\"01\",\"slh_dsa\":\"02\"}", AccountSignature(byteArrayOf(1), byteArrayOf(2)).json())
    }
}
