// Mesmo formato do e2ee.py: priv = x25519 32 | mlkem seed 64 | ed25519 32 | mldsa seed 32
// pub = x25519 32 | mlkem 1568 | ed25519 32 | mldsa 1952 ; key_id = sha256(pub)[:16] em hex
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";

const hex = (u) => [...u].map((x) => x.toString(16).padStart(2, "0")).join("");
export const b64 = (u) => btoa(String.fromCharCode(...u));
export const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const sha256 = async (u) => new Uint8Array(await crypto.subtle.digest("SHA-256", u));

export async function derive(priv) {
  if (priv.length !== 160) throw new Error("chave privada inválida");
  const parts = [x25519.getPublicKey(priv.subarray(0, 32)), ml_kem1024.keygen(priv.subarray(32, 96)).publicKey,
    ed25519.getPublicKey(priv.subarray(96, 128)), ml_dsa65.keygen(priv.subarray(128, 160)).publicKey];
  const pub = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let i = 0;
  for (const p of parts) { pub.set(p, i); i += p.length; }
  return { pub, keyId: hex((await sha256(pub)).subarray(0, 16)) };
}

export async function generate() {
  const priv = crypto.getRandomValues(new Uint8Array(160));
  const { pub, keyId } = await derive(priv);
  return { pub, keyId, privText: `E2EE-PRIV-${keyId}\n${b64(priv)}\n` };
}

export async function fromPrivText(text) {  // devolve o key_id; confere que a privada bate com o id do arquivo
  const [tag, body] = text.trim().split(/\s+/);
  const m = /^E2EE-PRIV-([0-9a-f]{32})$/.exec(tag ?? "");
  if (!m || !body) throw new Error("arquivo de chave inválido");
  if ((await derive(unb64(body))).keyId !== m[1]) throw new Error("a chave privada não confere com o identificador do arquivo");
  return m[1];
}

export async function newToken() {  // token de API da empresa: aparece uma vez; só o hash vai para o banco
  const token = b64(crypto.getRandomValues(new Uint8Array(32))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return { token, hash: hex(await sha256(new TextEncoder().encode(token))) };
}
