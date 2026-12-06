package e2ee

import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.util.Base64

class E2eeTest {
    private fun vetor(k: String) = javaClass.getResource("/vetor.txt")!!.readText().lines().first { it.startsWith("$k=") }.substringAfter("=")
    private fun d(k: String) = Base64.getDecoder().decode(vetor(k))

    @Test fun decifraMensagemFeitaNoPython() {
        val a = d("a_priv"); val apub = d("a_pub"); val b = d("b_priv")
        assertArrayEquals(apub, E2ee.load(a).pub)  // derivação de chaves idêntica à do Python
        val (sid, msg) = E2ee.decrypt(d("blob"), b) { if (it == E2ee.keyId(apub)) apub else null }
        assertEquals(E2ee.keyId(apub), sid); assertEquals("Olá do Python! ção", String(msg))
    }

    @Test fun idaEVoltaAdulteracaoEAssinaturaFalsa() {
        val (a, apub) = E2ee.gen(); val (b, bpub) = E2ee.gen(); val (_, cpub) = E2ee.gen()
        val look = { i: String -> if (i == E2ee.keyId(apub)) apub else null }
        val blob = E2ee.encrypt("segredo".toByteArray(), bpub, a)
        assertEquals("segredo", String(E2ee.decrypt(blob, b, look).second))
        assertThrows(Exception::class.java) { E2ee.decrypt(blob.also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }, b, look) }
        assertThrows(Exception::class.java) { E2ee.decrypt(E2ee.encrypt("x".toByteArray(), bpub, a), b) { cpub } }
        val e = Base64.getEncoder()  // o Python lê isto em test_android_interop.py
        File(System.getProperty("java.io.tmpdir"), "kotlin_blob.txt").writeText("b_priv=${e.encodeToString(b)}\na_pub=${e.encodeToString(apub)}\nblob=${e.encodeToString(E2ee.encrypt("do kotlin".toByteArray(), bpub, a))}\n")
    }
}
