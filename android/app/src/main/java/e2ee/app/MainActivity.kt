package e2ee.app

import android.app.Activity
import android.os.Bundle
import android.text.InputType
import android.widget.*
import e2ee.E2ee
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.Base64
import kotlin.concurrent.thread

/** Cliente do e2ee-conect.py para Android: mesmas chamadas RPC no Supabase, mesmo formato de bytes. */
class MainActivity : Activity() {
    // MAC não é acessível no Android moderno nem chega ao servidor por HTTP: id aleatório do aparelho.
    private val dev by lazy { prefs.getString("dev", null) ?: java.util.UUID.randomUUID().toString().replace("-", "").also { prefs.edit().putString("dev", it).apply() } }
    private val prefs by lazy { getSharedPreferences("cfg", MODE_PRIVATE) }  // shortcut: chave privada em prefs privadas do app; use Keystore para endurecer
    private fun field(hint: String, key: String, multi: Boolean = false) = EditText(this).apply {
        setHint(hint); setText(prefs.getString(key, "")); if (multi) { inputType = InputType.TYPE_TEXT_FLAG_MULTI_LINE; minLines = 3 } else setSingleLine()
    }

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        val url = field("Supabase URL", "url"); val anon = field("Anon key", "anon"); val tok = field("Token da empresa", "tok")
        val priv = field("Minha chave privada (E2EE-PRIV-...)", "priv", true); val dest = field("Empresa de destino", "dest")
        val prod = field("Modo envio: URL da produção do destino (https://…)", "prod"); val sendKey = field("Modo envio: x-send-key (se a produção exigir)", "sendkey")
        val inp = EditText(this).apply { hint = "Mensagem (cifrar) ou cifrado em base64 (decifrar)"; minLines = 3 }
        val out = TextView(this).apply { setTextIsSelectable(true) }
        fun save() = prefs.edit().putString("url", url.text.toString()).putString("anon", anon.text.toString()).putString("tok", tok.text.toString())
            .putString("priv", priv.text.toString()).putString("dest", dest.text.toString()).putString("prod", prod.text.toString()).putString("sendkey", sendKey.text.toString()).apply()

        fun rpc(fn: String, args: JSONObject): Any {
            val c = URL(url.text.toString().trimEnd('/') + "/rest/v1/rpc/" + fn).openConnection() as HttpURLConnection
            c.requestMethod = "POST"; c.doOutput = true; c.connectTimeout = 20000; c.readTimeout = 20000
            c.setRequestProperty("apikey", anon.text.toString()); c.setRequestProperty("Authorization", "Bearer " + anon.text)
            c.setRequestProperty("Content-Type", "application/json"); c.outputStream.use { it.write(args.toString().toByteArray()) }
            val body = c.inputStream.bufferedReader().readText()
            return if (body.startsWith("[")) JSONArray(body) else body.trim('"')
        }
        fun post(path: String, body: JSONObject): JSONObject {  // produção do destino (não é o Supabase)
            val base = prod.text.toString().trim().trimEnd('/'); if (!base.startsWith("https://")) throw Exception("a URL da produção precisa ser https")
            val c = URL(base + path).openConnection() as HttpURLConnection
            c.requestMethod = "POST"; c.doOutput = true; c.connectTimeout = 20000; c.readTimeout = 20000; c.setRequestProperty("Content-Type", "application/json")
            if (sendKey.text.isNotEmpty()) c.setRequestProperty("x-send-key", sendKey.text.toString())
            c.outputStream.use { it.write(body.toString().toByteArray()) }
            val ok = c.responseCode in 200..299; val t = (if (ok) c.inputStream else c.errorStream).bufferedReader().readText()
            if (!ok) throw Exception(runCatching { JSONObject(t).getString("erro") }.getOrDefault("erro ${c.responseCode}")); return JSONObject(t)
        }
        fun work(f: () -> String) { save(); out.text = "..."; thread { val r = try { f() } catch (e: Exception) { "erro: ${e.message}" }; runOnUiThread { out.text = r } } }
        fun myPriv(): ByteArray {
            val p = E2ee.privParse(priv.text.toString()); val id = E2ee.keyId(E2ee.load(p).pub)
            val st = rpc("use_key", JSONObject().put("p_key_id", id).put("p_device", dev))
            if (st == "regenerated") throw Exception("chave e2ee (ponta a ponta) foi regenerada, saia do app e entre de novo\nAssinatura: one mapas officeal")
            if (st != "ok") throw Exception(if (st == "banned") "este IP/dispositivo foi banido do e2ee" else "esta chave já tem o limite de 2 portadores")
            return p
        }

        val enc = Button(this).apply { text = "Cifrar e assinar"; setOnClickListener { work {
            val p = myPriv(); val r = rpc("get_pub", JSONObject().put("p_token", tok.text).put("p_company", dest.text).put("p_device", dev)) as JSONArray
            if (r.length() == 0) throw Exception("empresa sem chave ativa")
            val pub = Base64.getDecoder().decode(r.getJSONObject(0).getString("pub"))
            Base64.getEncoder().encodeToString(E2ee.encrypt(inp.text.toString().toByteArray(), pub, p))
        } } }
        val dec = Button(this).apply { text = "Decifrar e verificar"; setOnClickListener { work {
            val p = myPriv()
            val (sid, msg) = E2ee.decrypt(Base64.getDecoder().decode(inp.text.toString().trim()), p) { id ->
                val r = rpc("lookup_key", JSONObject().put("p_token", tok.text).put("p_key_id", id).put("p_device", dev)) as JSONArray
                if (r.length() > 0 && r.getJSONObject(0).getString("status") == "active") Base64.getDecoder().decode(r.getJSONObject(0).getString("pub")) else null
            }
            "assinado por $sid\n" + String(msg)
        } } }

        // Modo envio: create-key cria uma chave de uso único NESTE envio (só na memória: não vai ao Supabase, nem à empresa, nem às prefs).
        // O servidor da produção cria a dele só para este envio; o app cifra, apaga a sua e o servidor apaga a dele ao receber.
        val send = Button(this).apply { text = "Enviar (chave de uso único)"; setOnClickListener { work {
            val (kPriv, kPub) = E2ee.gen()
            try {
                val a = post("/envio/abrir", JSONObject())
                val blob = E2ee.encrypt(inp.text.toString().toByteArray(), Base64.getDecoder().decode(a.getString("pub")), kPriv)
                post("/envio/enviar", JSONObject().put("eph_id", a.getString("eph_id")).put("signer_pub", Base64.getEncoder().encodeToString(kPub)).put("cifrado", Base64.getEncoder().encodeToString(blob)))
                "enviado. A chave de uso único foi apagada no app e no servidor."
            } finally { kPriv.fill(0) }  // remove a chave do app, com sucesso ou erro
        } } }

        setContentView(ScrollView(this).apply { addView(LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.VERTICAL; setPadding(32, 32, 32, 32)
            listOf(url, anon, tok, priv, dest, prod, sendKey, inp, enc, dec, send, out).forEach { addView(it) }
        }) })
    }
}
