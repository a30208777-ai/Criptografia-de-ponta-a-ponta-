// Teste do site no Chromium. Uso: npm run build && node test/e2e.mjs   
import { createRequire } from "node:module"; const { chromium } = createRequire("/opt/node22/lib/node_modules/")("playwright");  // playwright global do ambiente
import http from "node:http"; import fs from "node:fs"; import path from "node:path"; import assert from "node:assert/strict"; import { execFileSync } from "node:child_process";
const root = path.resolve(import.meta.dirname, "../_site"), repo = path.resolve(import.meta.dirname, "../..");
const srv = http.createServer((q, r) => { const f = path.join(root, q.url.split("?")[0] === "/" ? "index.html" : q.url.split("?")[0]);
  fs.readFile(f, (e, d) => { if (e) { r.writeHead(404).end(); } else { r.writeHead(200, { "content-type": f.endsWith(".js") ? "text/javascript" : "text/html" }).end(d); } }); }).listen(0);
const base = `http://127.0.0.1:${srv.address().port}/`;
const browser = await chromium.launch(); const ok = (m) => console.log("ok:", m);
const OLD = "3a9552f53221d00fa45c109337e52012", NEW = "5f9df2de6f06c8b492f14b1bbd85a084", CONT = "yaerrasdeletefgucomquifubaom";
const newPage = async () => { const p = await (await browser.newContext()).newPage(); p.on("pageerror", (e) => { throw e; }); return p; };

{ // 1) cadastro: o navegador só manda nome/e-mail/URL à função; nenhuma chave é gerada nem mostrada no navegador
  const p = await newPage(); let sent;
  await p.route("**/rest/v1/rpc/key_status", (r) => r.fulfill({ json: [] }));
  await p.route("**/functions/v1/create-company", (r) => { sent = r.request().postDataJSON(); r.fulfill({ json: { key_id: NEW, status: "active" } }); });
  await p.goto(base);
  await p.fill("#s-nome", "Acme Teste"); await p.fill("#s-email", "dono@gmail.com"); await p.fill("#s-url", "https://producao.acme.com/e2ee");
  await p.click("#s-form button"); await p.waitForSelector("#criada:not([hidden])");
  assert.deepEqual(sent, { name: "Acme Teste", email: "dono@gmail.com", deliver_url: "https://producao.acme.com/e2ee" });
  assert.equal(await p.textContent("#r-id"), NEW); assert.equal(await p.textContent("#r-url"), "https://producao.acme.com/e2ee");
  assert.equal(await p.locator("textarea, #r-dl").count(), 0);
  ok("cadastro: chave gerada pelo banco e entregue na produção; o navegador não vê a privada");
}
{ // 1b) erro da função (produção recusou a entrega) aparece ao usuário
  const p = await newPage();
  await p.route("**/rest/v1/rpc/key_status", (r) => r.fulfill({ json: [] }));
  await p.route("**/functions/v1/create-company", (r) => r.fulfill({ status: 502, json: { erro: "sua produção não aceitou a entrega" } }));
  await p.goto(base); await p.fill("#s-nome", "Acme Teste"); await p.fill("#s-email", "dono@gmail.com"); await p.fill("#s-url", "https://producao.acme.com/e2ee");
  await p.click("#s-form button"); await p.waitForFunction(() => document.getElementById("s-msg").textContent.includes("não aceitou"));
  assert.equal(await p.locator("#criada:not([hidden])").count(), 0); ok("falha na entrega não cria conta");
}
{ // 1c) chave pública: aviso com ok / não irei continuar; só com ok vai a assinatura (Ed25519, conferida pelo Python)
  const repo = path.resolve(import.meta.dirname, "../..");
  const [txt, pubb64] = execFileSync("python3", ["-c", "import e2ee,base64;p,q=e2ee.gen();print(e2ee.priv_text(p,q).replace(chr(10),'|'));print(base64.b64encode(e2ee.load(p)[4]).decode())"], { cwd: repo }).toString().trim().split("\n");
  const keyText = txt.replaceAll("|", "\n"), tmp = path.join(repo, "segredos-teste"); fs.mkdirSync(tmp, { recursive: true }); const kf = path.join(tmp, "e2e.key"); fs.writeFileSync(kf, keyText);
  const p = await newPage(); let sent = 0, body;
  await p.route("**/rest/v1/rpc/key_status", (r) => r.fulfill({ json: [] }));
  await p.route("**/functions/v1/make-public", (r) => { sent++; body = r.request().postDataJSON(); r.fulfill({ json: { key_id: body.key_id, nova_chave: NEW, modo: "publica" } }); });
  await p.goto(base); await p.setInputFiles("#p-file", kf); await p.click("#p-btn"); await p.waitForSelector("#aviso0:not([hidden])");
  assert.ok((await p.textContent("#aviso0")).includes("AVISO DE 0 PROTEÇÃO")); assert.equal(sent, 0);
  await p.click("#a-no"); await p.waitForSelector("#inicio:not([hidden])"); assert.equal(sent, 0);
  await p.click("#p-btn"); await p.click("#a-ok"); await p.waitForSelector("#publica:not([hidden])");
  assert.equal(sent, 1); assert.equal(await p.textContent("#pub-nova"), NEW);
  const okSig = execFileSync("python3", ["-c", "import sys,json,base64,e2ee;from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as K;d=json.loads(sys.stdin.read());pub=base64.b64decode(sys.argv[1]);K.from_public_bytes(pub[1600:1632]).verify(base64.b64decode(d['sig']),f\"e2ee-public:{d['key_id']}:{d['ts']}\".encode());print('ok')", pubb64], { cwd: repo, input: JSON.stringify(body) }).toString().trim();
  assert.equal(okSig, "ok"); assert.ok(!JSON.stringify(body).includes(keyText.split("\n")[1]), "a privada não pode ser enviada");
  ok("chave pública: aviso, cancelar não envia nada, ok envia só a assinatura (válida)");
}
{ // 1d) rotação diária: o site mostra o aviso (sem redirecionamento de exposição) e esquece a identidade local
  const p = await newPage();
  await p.addInitScript(() => localStorage.getItem("e2ee_id") || localStorage.setItem("e2ee_id", JSON.stringify({ keyId: "3a9552f53221d00fa45c109337e52012", email: "a@b.co", rand: "001" })));
  await p.route("**/rest/v1/rpc/key_status", (r) => r.fulfill({ json: [{ key_id: OLD, status: "regenerated", replaced_by: NEW }] }));
  await p.goto(base); await p.waitForFunction(() => document.getElementById("estado").textContent.includes("foi regenerada"));
  const t = await p.textContent("#estado"); assert.ok(t.includes("saia do app e entre de novo") && t.includes("Assinatura: one mapas officeal"));
  assert.equal(new URL(p.url()).search, ""); assert.equal(await p.evaluate(() => localStorage.getItem("e2ee_id")), null);
  ok("chave regenerada: aviso com assinatura, sem ban e sem redirecionamento");
}
{ // 2) redirecionamento quando a chave foi exposta (resposta simulada)
  const p = await newPage();
  await p.addInitScript(() => localStorage.getItem("e2ee_id") || localStorage.setItem("e2ee_id", JSON.stringify({ keyId: "3a9552f53221d00fa45c109337e52012", email: "onemapasofficeal@gmail.com", rand: "093" })));
  await p.route("**/rest/v1/rpc/key_status", (r) => r.fulfill({ json: r.request().postDataJSON().p_key_id === OLD ? [{ key_id: OLD, status: "revoked", replaced_by: NEW }] : [{ key_id: NEW, status: "active", replaced_by: null }] }));
  await p.goto(base); await p.waitForSelector("#erro:not([hidden])");
  const u = new URL(p.url()); assert.equal(u.searchParams.get("error"), "chaveex"); assert.equal(u.searchParams.get("chave"), OLD); assert.equal(u.searchParams.get("chave-b"), NEW);
  assert.equal(u.searchParams.get("container"), CONT); assert.equal(u.searchParams.get("iduser"), "093onemapasofficeal@gmail.com");
  assert.equal(await p.textContent("#e-velha"), OLD); assert.equal(await p.textContent("#e-nova"), NEW);
  await p.click("#e-ok"); await p.waitForSelector("#inicio:not([hidden])"); assert.equal(new URL(p.url()).search, "");
  assert.equal(JSON.parse(await p.evaluate(() => localStorage.getItem("e2ee_id"))).keyId, NEW);
  ok("redirecionamento ?error=chaveex&chave=…&chave-b=…&container=…&iduser=… e confirmação");
}
{ // 3) a página de erro não executa HTML do link e rejeita links adulterados
  const p = await newPage(); let boom = false; await p.exposeFunction("boom", () => { boom = true; });
  await p.goto(`${base}?error=chaveex&chave=${OLD}&chave-b=${NEW}&container=${CONT}&iduser=${encodeURIComponent("<img src=x onerror=boom()>")}`);
  await p.waitForSelector("#erro:not([hidden])"); await p.waitForTimeout(300); assert.equal(boom, false);
  assert.ok((await p.textContent("#e-user")).includes("<img")); assert.equal(await p.locator("#erro img").count(), 0);
  for (const bad of [`?error=chaveex&chave=${OLD}&chave-b=${NEW}&container=outro&iduser=x`, `?error=chaveex&chave=zz&chave-b=${NEW}&container=${CONT}&iduser=x`]) {
    await p.goto(base + bad); await p.waitForSelector("#invalido:not([hidden])"); }
  ok("sem XSS e links adulterados são rejeitados");
}
{ // 4) contra o Supabase real: a chave antiga da empresa de teste foi substituída pela nova
  const p = await newPage();  // dispositivo fixo: não gasta as 2 vagas da chave a cada execução
  await p.addInitScript(() => { localStorage.getItem("e2ee_id") || localStorage.setItem("e2ee_id", JSON.stringify({ keyId: "3a9552f53221d00fa45c109337e52012", email: "onemapasofficeal@gmail.com", rand: "093" })); localStorage.setItem("e2ee_dev", "teste-e2e-fixo"); });
  await p.goto(base); await p.waitForSelector("#erro:not([hidden])", { timeout: 30000 });
  assert.equal(new URL(p.url()).searchParams.get("chave-b"), NEW); ok("redirecionamento real (Supabase): " + p.url().slice(base.length));
}
await browser.close(); srv.close();
