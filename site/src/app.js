import { fromPrivText, signPublic } from "./keys.js";

const SUPABASE_URL = "https://mmpvktpvtekjqbdmupwg.supabase.co";
const ANON = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Im1tcHZrdHB2dGVranFiZG11cHdnIiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTY1OTAwMDksImV4cCI6MjExMjE2NjAwOX0.W2b_7YIlAdLQp8gnWquYR7YgRllPCy5clIAFg-Ni6h4";  // chave pública (anon)
const CONTAINER = "yaerrasdeletefgucomquifubaom";  // valor fixo do redirecionamento
const ID32 = /^[0-9a-f]{32}$/;
const $ = (id) => document.getElementById(id);
const show = (id) => { for (const s of document.querySelectorAll("main > section")) s.hidden = s.id !== id; };
const say = (id, msg) => { $(id).textContent = msg; };

async function rpc(fn, args) {
  const r = await fetch(`${SUPABASE_URL}/rest/v1/rpc/${fn}`, { method: "POST", headers: { apikey: ANON, Authorization: "Bearer " + ANON, "Content-Type": "application/json" }, body: JSON.stringify(args) });
  const body = await r.json().catch(() => null);
  if (!r.ok) throw new Error(body?.message ?? `erro ${r.status}`);
  return body;
}

// identidade local: só o id da chave, o e-mail e o prefixo aleatório. A chave privada NUNCA fica no navegador.
const load = () => { try { return JSON.parse(localStorage.getItem("e2ee_id")); } catch { return null; } };
const save = (id) => localStorage.setItem("e2ee_id", JSON.stringify(id));
// id deste navegador: o servidor limita cada chave a 2 portadores e bane quem usar a chave-isca
const device = () => { let d = localStorage.getItem("e2ee_dev"); if (!d) { d = [...crypto.getRandomValues(new Uint8Array(16))].map((x) => x.toString(16).padStart(2, "0")).join(""); localStorage.setItem("e2ee_dev", d); } return d; };
const rand3 = () => String(crypto.getRandomValues(new Uint16Array(1))[0] % 1000).padStart(3, "0");

function redirectExposed(me, novo) {
  const q = new URLSearchParams({ error: "chaveex", chave: me.keyId, "chave-b": novo, container: CONTAINER, iduser: me.rand + me.email });
  location.replace(location.pathname + "?" + q);
}

async function check(me) {
  const rows = await rpc("key_status", { p_key_id: me.keyId, p_device: device() });
  const s = rows[0];
  if (!s) return say("estado", "Chave não encontrada no registro (ou este dispositivo foi banido).");
  if (s.status === "regenerated") {  // rotação diária: avisa e limpa a identidade local para entrar de novo com o arquivo da chave nova
    localStorage.removeItem("e2ee_id");
    return say("estado", "chave e2ee (ponta a ponta) foi regenerada, saia do app e entre de novo\nAssinatura: one mapas officeal");
  }
  if (s.status === "revoked" && s.replaced_by) return redirectExposed(me, s.replaced_by);
  if (s.status === "revoked") return say("estado", "Esta chave foi revogada e ainda não há chave nova. Crie uma nova abaixo.");
  say("estado", `Chave ativa: ${s.key_id}`);
}

function errorView(q) {
  const velha = q.get("chave") ?? "", nova = q.get("chave-b") ?? "";
  if (q.get("container") !== CONTAINER || !ID32.test(velha) || !ID32.test(nova)) { show("invalido"); return; }
  $("e-velha").textContent = velha; $("e-nova").textContent = nova; $("e-user").textContent = (q.get("iduser") ?? "").slice(0, 200);
  $("e-ok").onclick = () => {  // o usuário confirma que já usa a chave nova: passa a acompanhar a chave-b
    const me = load(); if (me) save({ ...me, keyId: nova });
    location.replace(location.pathname);
  };
  show("erro");
}

async function signup(ev) {
  ev.preventDefault(); say("s-msg", "Criando a chave e enviando para a sua produção…");
  try {
    const name = $("s-nome").value.trim(), email = $("s-email").value.trim(), url = $("s-url").value.trim();
    const r = await fetch(`${SUPABASE_URL}/functions/v1/create-company`, { method: "POST", headers: { apikey: ANON, Authorization: "Bearer " + ANON, "Content-Type": "application/json" }, body: JSON.stringify({ name, email, deliver_url: url }) });
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body.erro ?? `erro ${r.status}`);
    save({ keyId: body.key_id, email, rand: rand3() });
    $("r-id").textContent = body.key_id; $("r-url").textContent = url;
    show("criada");
  } catch (e) { say("s-msg", "Não foi possível criar: " + e.message); }
}

async function entrar(ev) {
  ev.preventDefault(); say("l-msg", "");
  try {
    const email = $("l-email").value.trim(), file = $("l-file").files[0];
    if (!file || !email) throw new Error("informe o e-mail e escolha o arquivo da chave");
    const me = { keyId: await fromPrivText(await file.text()), email, rand: rand3() };  // o arquivo é lido só aqui, no navegador
    save(me); await check(me);
  } catch (e) { say("l-msg", e.message); }
}

let pendente = null;  // texto da chave privada lido para o modo público (só em memória)
async function pedirPublica() {
  say("p-msg", "");
  try {
    const f = $("p-file").files[0]; if (!f) throw new Error("escolha o arquivo da chave");
    const text = await f.text(); await fromPrivText(text); pendente = text; show("aviso0");
  } catch (e) { say("p-msg", e.message); }
}
async function confirmarPublica() {
  say("a-msg", "Ativando…");
  try {
    const body = await signPublic(pendente), r = await fetch(`${SUPABASE_URL}/functions/v1/make-public`, { method: "POST", headers: { apikey: ANON, Authorization: "Bearer " + ANON, "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error(j.erro ?? `erro ${r.status}`);
    pendente = null; $("pub-velha").textContent = j.key_id; $("pub-nova").textContent = j.nova_chave; show("publica");
  } catch (e) { say("a-msg", "Não foi possível ativar: " + e.message); }
}

async function boot() {
  const q = new URLSearchParams(location.search);
  if (q.get("error") === "chaveex") return errorView(q);
  show("inicio"); $("s-form").onsubmit = signup; $("l-form").onsubmit = entrar;
  $("p-btn").onclick = pedirPublica; $("a-ok").onclick = confirmarPublica;
  $("a-no").onclick = () => { pendente = null; say("a-msg", ""); show("inicio"); };
  const me = load();
  if (me) try { await check(me); } catch (e) { say("estado", "Não consegui consultar o registro: " + e.message); }
}
boot();
