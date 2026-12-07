// Cadastro público: o servidor gera a chave, entrega a privada na produção que a pessoa digitou e registra só a pública.
// A chave privada nunca é devolvida ao navegador nem gravada no banco. Só registra se a entrega der certo.
import { ml_kem1024 } from "npm:@noble/post-quantum@0.7.1/ml-kem.js";
import { ml_dsa65 } from "npm:@noble/post-quantum@0.7.1/ml-dsa.js";
import { ed25519, x25519 } from "npm:@noble/curves@2.4.0/ed25519.js";

const URL_ = Deno.env.get("SUPABASE_URL")!, SK = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "content-type, apikey, authorization", "Access-Control-Allow-Methods": "POST, OPTIONS" };
const json = (o: unknown, status = 200) => Response.json(o, { status, headers: CORS });
const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));
const hex = (u: Uint8Array) => [...u].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha256 = async (d: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", d));
const cat = (...a: Uint8Array[]) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };

// Mesmo formato do e2ee.py: priv = x25519 32 | mlkem seed 64 | ed25519 32 | mldsa seed 32
async function derive(priv: Uint8Array) {
  const pub = cat(x25519.getPublicKey(priv.subarray(0, 32)), ml_kem1024.keygen(priv.subarray(32, 96)).publicKey,
    ed25519.getPublicKey(priv.subarray(96, 128)), ml_dsa65.keygen(priv.subarray(128, 160)).publicKey);
  return { pub, id: hex((await sha256(pub)).subarray(0, 16)) };
}

async function db(method: string, path: string, body?: unknown) {
  const r = await fetch(`${URL_}/rest/v1/${path}`, { method, headers: { apikey: SK, Authorization: `Bearer ${SK}`, "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
  const t = await r.text(); if (!r.ok) throw new Error(t || `db ${r.status}`);
  return t ? JSON.parse(t) : null;
}

// só https com nome de domínio público: sem IP, localhost ou nomes internos (evita usar a função para atingir a rede interna)
function urlOk(s: string): URL | null {
  try {
    const u = new URL(s), h = u.hostname;
    if (u.protocol !== "https:" || u.username || u.port && u.port !== "443") return null;
    if (!h.includes(".") || h.startsWith("[") || /^[0-9.]+$/.test(h) || /\.(local|internal|localhost|lan|home|corp)$/i.test(h)) return null;
    return u;
  } catch { return null; }
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: CORS });
  if (req.method !== "POST") return json({ erro: "método não permitido" }, 405);
  const b = await req.json().catch(() => null);
  const name = String(b?.name ?? "").trim(), email = String(b?.email ?? "").trim(), url = urlOk(String(b?.deliver_url ?? "").trim());
  if (!/^[A-Za-z0-9 _.\-]{2,64}$/.test(name)) return json({ erro: "nome inválido" }, 400);
  if (!/^[^\s@]{1,64}@[^\s@]{1,255}$/.test(email)) return json({ erro: "e-mail inválido" }, 400);
  if (!url) return json({ erro: "a URL da produção precisa ser https com um domínio público" }, 400);
  const ip = (req.headers.get("x-forwarded-for") ?? "").split(",")[0].trim() || "desconhecido";
  try {
    const since = new Date(Date.now() - 3600_000).toISOString();
    const recentes = await db("GET", `companies?created_ip=eq.${encodeURIComponent(ip)}&created_at=gt.${encodeURIComponent(since)}&select=id`);
    if (recentes.length >= 5) return json({ erro: "muitos cadastros deste IP, tente mais tarde" }, 429);
    if ((await db("GET", `companies?name=eq.${encodeURIComponent(name)}&select=id`)).length) return json({ erro: "já existe uma empresa com este nome" }, 409);

    const priv = crypto.getRandomValues(new Uint8Array(160)), k = await derive(priv);
    const tokenRaw = b64(crypto.getRandomValues(new Uint8Array(32))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const tokenHash = hex(await sha256(new TextEncoder().encode(tokenRaw)));
    let ok = false;
    try {
      const r = await fetch(url, { method: "POST", redirect: "error", headers: { "Content-Type": "application/json" }, signal: AbortSignal.timeout(10000),
        body: JSON.stringify({ key_id: k.id, private_key: `E2EE-PRIV-${k.id}\n${b64(priv)}\n`, api_token: tokenRaw }) });
      ok = r.ok;
    } catch { /* ok continua false */ }
    if (!ok) return json({ erro: "sua produção não aceitou a entrega da chave (precisa responder 2xx ao POST). Nada foi cadastrado." }, 502);

    await db("POST", "rpc/create_company", { p_name: name, p_email: email, p_deliver_url: url.href, p_token_hash: tokenHash, p_key_id: k.id, p_pub: b64(k.pub), p_ip: ip });
    return json({ key_id: k.id, status: "active" });  // a privada e o token foram só para a produção
  } catch (e) { return json({ erro: "não foi possível cadastrar" }, 500); }
});
