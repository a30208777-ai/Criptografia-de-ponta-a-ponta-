package e2ee

import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.engines.ChaCha7539Engine
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.modes.AEADCipher
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.modes.GCMSIVBlockCipher
import org.bouncycastle.crypto.params.*
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.KeyGenerationParameters
import org.bouncycastle.pqc.crypto.mldsa.*
import org.bouncycastle.pqc.crypto.mlkem.*
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/** Porte do e2ee.py (mesmo formato de bytes). pub = x25519 32 | mlkem 1568 | ed25519 32 | mldsa 1952 ; priv = 32 | seed 64 | 32 | seed 32 */
object E2ee {
    private const val HEAD = 1600
    private const val SIG = 64 + 3309
    private val rnd = SecureRandom()

    class Keys(val x: ByteArray, val mlkemSeed: ByteArray, val ed: ByteArray, val dsaSeed: ByteArray, val pub: ByteArray)

    private fun sha256(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b)
    fun keyId(pub: ByteArray) = sha256(pub).copyOf(16).joinToString("") { "%02x".format(it) }

    private fun fixed(seed: ByteArray) = object : SecureRandom() { override fun nextBytes(b: ByteArray) { System.arraycopy(seed, 0, b, 0, b.size) } }
    private fun kemPair(seed: ByteArray) = MLKEMKeyPairGenerator().apply { init(MLKEMKeyGenerationParameters(rnd, MLKEMParameters.ml_kem_1024)) }.internalGenerateKeyPair(seed.copyOfRange(0, 32), seed.copyOfRange(32, 64))
    private fun dsaPair(seed: ByteArray) = MLDSAKeyPairGenerator().apply { init(MLDSAKeyGenerationParameters(fixed(seed), MLDSAParameters.ml_dsa_65)) }.generateKeyPair()

    fun load(priv: ByteArray): Keys {
        require(priv.size == 160) { "chave privada inválida" }
        val x = priv.copyOfRange(0, 32); val ms = priv.copyOfRange(32, 96); val ed = priv.copyOfRange(96, 128); val ds = priv.copyOfRange(128, 160)
        val xp = X25519PrivateKeyParameters(x, 0).generatePublicKey().encoded
        val mp = (kemPair(ms).public as MLKEMPublicKeyParameters).encoded
        val ep = Ed25519PrivateKeyParameters(ed, 0).generatePublicKey().encoded
        val dp = (dsaPair(ds).public as MLDSAPublicKeyParameters).encoded
        return Keys(x, ms, ed, ds, xp + mp + ep + dp)
    }

    fun privParse(text: String): ByteArray = Base64.getDecoder().decode(text.trim().split(Regex("\\s+"))[1])
    fun pubParse(text: String): ByteArray = Base64.getDecoder().decode(text.trim())

    private fun hkdf(ss: ByteArray, salt: ByteArray): List<ByteArray> {
        val g = HKDFBytesGenerator(SHA512Digest()); g.init(HKDFParameters(ss, salt, "e2ee-v3-pq".toByteArray()))
        val k = ByteArray(128); g.generateBytes(k, 0, 128)
        return listOf(k.copyOfRange(0, 32), k.copyOfRange(32, 64), k.copyOfRange(64, 96), k.copyOfRange(96, 128))
    }

    private fun perm(n: Int, key: ByteArray): IntArray {
        val e = ChaCha7539Engine(); e.init(true, ParametersWithIV(KeyParameter(key), ByteArray(12)))
        val z = ByteArray(4 * n); val ks = ByteArray(4 * n); e.processBytes(z, 0, z.size, ks, 0)
        val p = IntArray(n) { it }
        for (i in n - 1 downTo 1) {
            val j = (java.nio.ByteBuffer.wrap(ks, 4 * i, 4).order(java.nio.ByteOrder.LITTLE_ENDIAN).int.toLong() and 0xffffffffL) % (i + 1)
            val t = p[i]; p[i] = p[j.toInt()]; p[j.toInt()] = t
        }
        return p
    }
    private fun scramble(d: ByteArray, key: ByteArray): ByteArray { val p = perm(d.size, key); return ByteArray(d.size) { d[p[it]] } }
    private fun unscramble(d: ByteArray, key: ByteArray): ByteArray { val p = perm(d.size, key); val o = ByteArray(d.size); for (pos in d.indices) o[p[pos]] = d[pos]; return o }

    // camadas: 0 AES-256-GCM, 1 ChaCha20-Poly1305, 2 AES-256-GCM-SIV (nonce 12 | ct | tag 16)
    private fun run(layer: Int, enc: Boolean, key: ByteArray, nonce: ByteArray, aad: ByteArray, data: ByteArray): ByteArray {
        val c: AEADCipher = when (layer) {
            0 -> GCMBlockCipher.newInstance(AESEngine.newInstance())
            1 -> ChaCha20Poly1305()
            else -> GCMSIVBlockCipher(AESEngine.newInstance())
        }
        c.init(enc, AEADParameters(KeyParameter(key), 128, nonce, aad))
        val out = ByteArray(c.getOutputSize(data.size)); val n = c.processBytes(data, 0, data.size, out, 0)
        return out.copyOf(n + c.doFinal(out, n))  // lança InvalidCipherTextException se adulterado
    }

    private fun sigInput(dstPub: ByteArray, msg: ByteArray) = "e2ee-sig-v3".toByteArray() + sha256(dstPub) + msg

    fun gen(): Pair<ByteArray, ByteArray> {
        val priv = ByteArray(160).also { rnd.nextBytes(it) }
        return priv to load(priv).pub
    }

    fun encrypt(msg: ByteArray, dstPub: ByteArray, myPriv: ByteArray): ByteArray {
        val me = load(myPriv); val si = sigInput(dstPub, msg)
        val edSig = Ed25519Signer().also { it.init(true, Ed25519PrivateKeyParameters(me.ed, 0)); it.update(si, 0, si.size) }.generateSignature()
        val dsaSig = MLDSASigner().also { it.init(true, ParametersWithRandom(dsaPair(me.dsaSeed).private as MLDSAPrivateKeyParameters, rnd)); it.update(si, 0, si.size) }.generateSignature()
        val inner = hexToBytes(keyId(me.pub)) + edSig + dsaSig + msg
        val eph = ByteArray(32).also { rnd.nextBytes(it) }; val ephKey = X25519PrivateKeyParameters(eph, 0)
        val ephPub = ephKey.generatePublicKey().encoded
        val enc = MLKEMGenerator(rnd).generateEncapsulated(MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_1024, dstPub.copyOfRange(32, 1600)))
        val ssX = ByteArray(32).also { X25519Agreement().also { a -> a.init(ephKey) }.calculateAgreement(X25519PublicKeyParameters(dstPub, 0), it, 0) }
        val head = ephPub + enc.encapsulation
        val (k1, k2, k3, ks) = hkdf(ssX + enc.secret, head + dstPub)
        var d = scramble(inner, ks)
        for ((i, k) in listOf(k1, k2, k3).withIndex()) { val n = ByteArray(12).also { rnd.nextBytes(it) }; d = n + run(i, true, k, n, head, d) }
        return head + d
    }

    /** lookup(keyId) -> pub do remetente ou null. Retorna (idDoRemetente, mensagem); lança se algo não bater. */
    fun decrypt(blob: ByteArray, myPriv: ByteArray, lookup: (String) -> ByteArray?): Pair<String, ByteArray> {
        val me = load(myPriv)
        val head = blob.copyOfRange(0, HEAD); var d = blob.copyOfRange(HEAD, blob.size)
        val ssX = ByteArray(32).also { X25519Agreement().also { a -> a.init(X25519PrivateKeyParameters(me.x, 0)) }.calculateAgreement(X25519PublicKeyParameters(head, 0), it, 0) }
        val ssPq = MLKEMExtractor(kemPair(me.mlkemSeed).private as MLKEMPrivateKeyParameters).extractSecret(head.copyOfRange(32, HEAD))
        val (k1, k2, k3, ks) = hkdf(ssX + ssPq, head + me.pub)
        for ((i, k) in listOf(k3, k2, k1).withIndex()) { d = run(2 - i, false, k, d.copyOfRange(0, 12), head, d.copyOfRange(12, d.size)) }
        val inner = unscramble(d, ks)
        val sid = inner.copyOfRange(0, 16).joinToString("") { "%02x".format(it) }
        val edSig = inner.copyOfRange(16, 80); val dsaSig = inner.copyOfRange(80, 16 + SIG); val msg = inner.copyOfRange(16 + SIG, inner.size)
        val sp = lookup(sid)
        require(sp != null && keyId(sp) == sid) { "remetente desconhecido" }
        val si = sigInput(me.pub, msg)
        require(Ed25519Signer().also { it.init(false, Ed25519PublicKeyParameters(sp, 1600)); it.update(si, 0, si.size) }.verifySignature(edSig)) { "assinatura Ed25519 inválida" }
        require(MLDSASigner().also { it.init(false, MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, sp.copyOfRange(1632, sp.size))); it.update(si, 0, si.size) }.verifySignature(dsaSig)) { "assinatura ML-DSA inválida" }
        return sid to msg
    }

    private fun hexToBytes(h: String) = ByteArray(h.length / 2) { h.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}
