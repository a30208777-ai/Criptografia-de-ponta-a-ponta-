// Edge Function "internet explorer render": o scanner do Render chama aqui quando acha uma chave privada vazada.
// Valida a chave vazada, revoga, cria a nova, entrega na produção da empresa e avisa o dono por e-mail.
// Auth própria (header x-render-secret == secret RENDER_SECRET), por isso verify_jwt = false.
import { ml_kem1024 } from "npm:@noble/post-quantum@0.7.1/ml-kem.js";
import { ml_dsa65 } from "npm:@noble/post-quantum@0.7.1/ml-dsa.js";
import { ed25519, x25519 } from "npm:@noble/curves@2.4.0/ed25519.js";
import nodemailer from "npm:nodemailer@6.9.16";

const URL_ = Deno.env.get("SUPABASE_URL")!, SK = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const b64 = (u: Uint8Array) => btoa(String.fromCharCode(...u));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const hex = (u: Uint8Array) => [...u].map((x) => x.toString(16).padStart(2, "0")).join("");
const sha256 = async (d: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", d));
const cat = (...a: Uint8Array[]) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };

// Mesmo formato do e2ee.py: priv = x25519 32 | mlkem seed 64 | ed25519 32 | mldsa seed 32
async function derive(priv: Uint8Array) {
  const pub = cat(x25519.getPublicKey(priv.subarray(0, 32)), ml_kem1024.keygen(priv.subarray(32, 96)).publicKey,
    ed25519.getPublicKey(priv.subarray(96, 128)), ml_dsa65.keygen(priv.subarray(128, 160)).publicKey);
  return { pub, id: hex((await sha256(pub)).subarray(0, 16)) };
}

async function same(a: string, b: string) {  // comparação em tempo constante
  const [x, y] = await Promise.all([sha256(new TextEncoder().encode(a)), sha256(new TextEncoder().encode(b))]);
  let d = 0; for (let i = 0; i < 32; i++) d |= x[i] ^ y[i]; return d === 0;
}

async function db(method: string, path: string, body?: unknown) {
  const r = await fetch(`${URL_}/rest/v1/${path}`, {
    method, headers: { apikey: SK, Authorization: `Bearer ${SK}`, "Content-Type": "application/json", Prefer: "return=representation" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!r.ok) throw new Error(`db ${method} ${path.split("?")[0]}: ${r.status}`);
  const t = await r.text(); return t ? JSON.parse(t) : null;
}

async function mailConf(): Promise<Record<string, string>> {
  const r = await fetch(`${URL_}/rest/v1/rpc/mail_config`, { method: "POST", headers: { apikey: SK, Authorization: `Bearer ${SK}`, "Content-Type": "application/json" }, body: "{}" });
  return r.ok ? await r.json() : {};
}

async function sendMail(to: string, oldId: string, delivered: boolean) {
  const c = await mailConf();
  for (const k of ["smtp_host", "smtp_user", "smtp_pass", "mail_from", "site_url"]) if (!c[k]) return `falta '${k}' no Vault`;
  const port = Number(c.smtp_port || 465);  // Supabase bloqueia 25 e 587 nas Edge Functions: use 465 (TLS direto)
  const t = nodemailer.createTransport({ host: c.smtp_host, port, secure: port === 465, auth: { user: c.smtp_user, pass: c.smtp_pass } });
  const entrega = delivered ? "Uma nova chave foi criada e enviada para a sua produção."
    : "Uma nova chave foi criada, mas não conseguimos entregá-la na sua produção.";
  await t.sendMail({ from: c.mail_from, to, subject: "Sua chave E2EE foi encontrada exposta",
    text: `Oi, sou o assistente de segurança da e2ee.\n\nEncontramos sua chave exposta na internet. ${entrega}\n` +
      `Por motivo de segurança não posso enviá-la aqui. Entre no site: ${c.site_url}\n\n` +
      `Todos os IPs que usarem esta chave antiga (${oldId}) serão banidos do e2ee.\n\nAgradeço a compreensão.\nNão responda a este e-mail.\n` });
  return null;
}

async function rotate(oldId: string, leakedPriv: Uint8Array) {
  if (leakedPriv.length !== 160 || (await derive(leakedPriv)).id !== oldId) return { key_id: oldId, status: "ignorado: chave privada não confere" };
  const rows = await db("GET", `keys?key_id=eq.${oldId}&status=eq.active&select=company_id,companies(name,email,deliver_url)`);
  if (!rows?.length) return { key_id: oldId, status: "ignorado: não é chave ativa" };
  const { company_id, companies: c } = rows[0];
  await db("PATCH", `keys?key_id=eq.${oldId}`, { status: "revoked", revoked_at: new Date().toISOString() });
  const priv = crypto.getRandomValues(new Uint8Array(160)), n = await derive(priv);
  await db("POST", "keys", { key_id: n.id, company_id, pub: b64(n.pub) });
  await db("PATCH", `keys?key_id=eq.${oldId}`, { replaced_by: n.id });  // o site usa isto no redirecionamento
  let delivered = false;
  try {
    const u = new URL(c.deliver_url); if (u.protocol !== "https:") throw new Error("só https");
    const r = await fetch(u, { method: "POST", headers: { "Content-Type": "application/json" }, signal: AbortSignal.timeout(10000),
      body: JSON.stringify({ key_id: n.id, private_key: `E2EE-PRIV-${n.id}\n${b64(priv)}\n` }) });
    delivered = r.ok;
  } catch (_) { /* delivered continua false */ }
  let mailErr: string | null;
  try { mailErr = await sendMail(c.email, oldId, delivered); } catch (e) { mailErr = `falha no envio: ${(e as Error).message}`; }
  return { key_id: oldId, status: "rotacionada", empresa: c.name, nova_chave: n.id, entregue: delivered, email: mailErr ?? "enviado" };
}

Deno.serve(async (req) => {
  if (req.method !== "POST") return new Response("method not allowed", { status: 405 });
  const secret = Deno.env.get("RENDER_SECRET");
  if (!secret || !(await same(req.headers.get("x-render-secret") ?? "", secret))) return new Response("unauthorized", { status: 401 });
  const { findings } = await req.json().catch(() => ({ findings: [] }));
  const out = [];
  for (const f of (findings ?? []).slice(0, 20)) {
    try {
      if (!/^[0-9a-f]{32}$/.test(f.key_id ?? "")) { out.push({ key_id: String(f.key_id), status: "ignorado: id inválido" }); continue; }
      out.push(await rotate(f.key_id, unb64(f.private_key_b64 ?? "")));
    } catch (e) { out.push({ key_id: f.key_id, status: `erro: ${(e as Error).message}` }); }
  }
  return Response.json({ results: out });
});
