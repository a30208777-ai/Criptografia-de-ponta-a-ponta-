// "Chave pública": o dono (provado por assinatura Ed25519 com a chave privada, feita no navegador) tira a chave do limite de
// 2 portadores. A chave passa a ser tratada como comprometida: fica revogada + public_mode (sem ban), e nasce uma chave nova só privada
// entregue na produção da empresa. Se a entrega falhar, nada muda.
import { ml_kem1024 } from "npm:@noble/post-quantum@0.7.1/ml-kem.js";
import { ml_dsa65 } from "npm:@noble/post-quantum@0.7.1/ml-dsa.js";
import { ed25519, x25519 } from "npm:@noble/curves@2.4.0/ed25519.js";

const URL_ = Deno.env.get("SUPABASE_URL")!, SK = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "content-type, apikey, authorization", "Access-Control-Allow-Methods": "POST, OPTIONS" };
const json = (o: unknown, status = 200) => Response.json(o, { status, headers: CORS });
const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const hex = (u: Uint8Array) => [...u].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha256 = async (d: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", d));
const cat = (...a: Uint8Array[]) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };

async function derive(priv: Uint8Array) {
  const pub = cat(x25519.getPublicKey(priv.subarray(0, 32)), ml_kem1024.keygen(priv.subarray(32, 96)).publicKey,
    ed25519.getPublicKey(priv.subarray(96, 128)), ml_dsa65.keygen(priv.subarray(128, 160)).publicKey);
  return { pub, id: hex((await sha256(pub)).subarray(0, 16)) };
}
async function db(method: string, path: string, body?: unknown) {
  const r = await fetch(`${URL_}/rest/v1/${path}`, { method, headers: { apikey: SK, Authorization: `Bearer ${SK}`, "Content-Type": "application/json", Prefer: "return=representation" }, body: body === undefined ? undefined : JSON.stringify(body) });
  const t = await r.text(); if (!r.ok) throw new Error(t || `db ${r.status}`);
  return t ? JSON.parse(t) : null;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: CORS });
  if (req.method !== "POST") return json({ erro: "método não permitido" }, 405);
  const b = await req.json().catch(() => null);
  const id = String(b?.key_id ?? ""), ts = Number(b?.ts), sig = String(b?.sig ?? "");
  if (!/^[0-9a-f]{32}$/.test(id) || !Number.isFinite(ts) || Math.abs(Date.now() - ts) > 5 * 60_000) return json({ erro: "pedido inválido ou expirado" }, 400);
  try {
    const rows = await db("GET", `keys?key_id=eq.${id}&status=eq.active&public_mode=eq.false&select=pub,company_id,companies(email,deliver_url)`);
    if (!rows.length) return json({ erro: "chave não encontrada ou já não está ativa" }, 404);
    const { pub, company_id, companies: c } = rows[0];
    const edpub = unb64(pub).subarray(1600, 1632);  // x25519 32 + ml-kem 1568 → ed25519 32
    let ok = false;
    try { ok = ed25519.verify(unb64(sig), new TextEncoder().encode(`e2ee-public:${id}:${ts}`), edpub); } catch { /* ok = false */ }
    if (!ok) return json({ erro: "assinatura inválida: só o dono da chave privada pode ativar" }, 403);

    const priv = crypto.getRandomValues(new Uint8Array(160)), n = await derive(priv);
    const u = new URL(c.deliver_url); if (u.protocol !== "https:") return json({ erro: "a URL de produção cadastrada não é https" }, 400);
    let delivered = false;
    try {
      const r = await fetch(u, { method: "POST", redirect: "error", headers: { "Content-Type": "application/json" }, signal: AbortSignal.timeout(10000),
        body: JSON.stringify({ key_id: n.id, private_key: `E2EE-PRIV-${n.id}\n${b64(priv)}\n` }) });
      delivered = r.ok;
    } catch { /* delivered = false */ }
    if (!delivered) return json({ erro: "sua produção não aceitou a chave nova. Nada foi alterado." }, 502);

    await db("PATCH", `keys?key_id=eq.${id}`, { status: "revoked", revoked_at: new Date().toISOString(), public_mode: true });
    await db("POST", "keys", { key_id: n.id, company_id, pub: b64(n.pub) });
    await db("PATCH", `keys?key_id=eq.${id}`, { replaced_by: n.id });
    return json({ key_id: id, nova_chave: n.id, modo: "publica" });
  } catch (_) { return json({ erro: "não foi possível ativar" }, 500); }
});
