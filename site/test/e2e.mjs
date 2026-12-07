// Teste do site no Chromium. Uso: npm run build && node test/e2e.mjs   (precisa de python3 + cryptography para conferir o formato)
import { createRequire } from "node:module"; const { chromium } = createRequire("/opt/node22/lib/node_modules/")("playwright");  // playwright global do ambiente
import http from "node:http"; import fs from "node:fs"; import path from "node:path"; import crypto from "node:crypto"; import assert from "node:assert/strict"; import { execFileSync } from "node:child_process";
const root = path.resolve(import.meta.dirname, "../_site"), repo = path.resolve(import.meta.dirname, "../..");
const srv = http.createServer((q, r) => { const f = path.join(root, q.url.split("?")[0] === "/" ? "index.html" : q.url.split("?")[0]);
  fs.readFile(f, (e, d) => { if (e) { r.writeHead(404).end(); } else { r.writeHead(200, { "content-type": f.endsWith(".js") ? "text/javascript" : "text/html" }).end(d); } }); }).listen(0);
const base = `http://127.0.0.1:${srv.address().port}/`;
const browser = await chromium.launch(); const ok = (m) => console.log("ok:", m);
const OLD = "3a9552f53221d00fa45c109337e52012", NEW = "5f9df2de6f06c8b492f14b1bbd85a084", CONT = "yaerrasdeletefgucomquifubaom";
const newPage = async () => { const p = await (await browser.newContext()).newPage(); p.on("pageerror", (e) => { throw e; }); return p; };

{ // 1) cadastro: chave gerada no navegador, só a pública é enviada, e bate com o formato do Python
  const p = await newPage(); let sent;
  await p.route("**/rest/v1/rpc/key_status", (r) => r.fulfill({ json: [] }));
  await p.route("**/rest/v1/rpc/register_company", (r) => { sent = r.request().postDataJSON(); r.fulfill({ json: "ok" }); });
  await p.goto(base);
  await p.fill("#s-nome", "Acme Teste"); await p.fill("#s-email", "dono@gmail.com"); await p.fill("#s-url", "https://producao.acme.com/e2ee");
  await p.click("#s-form button"); await p.waitForSelector("#criada:not([hidden])", { timeout: 60000 });
  const priv = await p.inputValue("#r-key"), id = await p.textContent("#r-id");
  const pub = Buffer.from(sent.p_pub, "base64");
  assert.equal(pub.length, 3584); assert.equal(sent.p_key_id, id); assert.equal(crypto.createHash("sha256").update(pub).digest("hex").slice(0, 32), id);
  assert.equal(crypto.createHash("sha256").update(await p.textContent("#r-token")).digest("hex"), sent.p_token_hash);
  assert.ok(!JSON.stringify(sent).includes(priv.split("\n")[1]), "a privada não pode ser enviada");
  const py = execFileSync("python3", ["-c", "import sys,e2ee;t=sys.stdin.read();p=e2ee.priv_parse(t);print(e2ee.key_id(e2ee.load(p)[4]))"], { cwd: repo, input: priv }).toString().trim();
  assert.equal(py, id); // o Python deriva da chave privada gerada no navegador o mesmo id e a mesma pública
  const stored = await p.evaluate(() => localStorage.getItem("e2ee_id")); assert.ok(!stored.includes(priv.split("\n")[1]));
  ok("cadastro no navegador (pública enviada, privada fica local, formato igual ao Python)");
}
{ // 2) redirecionamento quando a chave foi exposta (resposta simulada)
  const p = await newPage();
  await p.addInitScript(() => localStorage.getItem("e2ee_id") || localStorage.setItem("e2ee_id", JSON.stringify({ keyId: "3a9552f53221d00fa45c109337e52012", email: "onemapasofficeal@gmail.com", rand: "093" })));
  await p.route("**/rest/v1/rpc/key_status", (r) => r.fulfill({ json: r.request().postDataJSON().p_key_id === OLD ? [{ status: "revoked", replaced_by: NEW }] : [{ status: "active", replaced_by: null }] }));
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
  const p = await newPage();
  await p.addInitScript(() => localStorage.getItem("e2ee_id") || localStorage.setItem("e2ee_id", JSON.stringify({ keyId: "3a9552f53221d00fa45c109337e52012", email: "onemapasofficeal@gmail.com", rand: "093" })));
  await p.goto(base); await p.waitForSelector("#erro:not([hidden])", { timeout: 30000 });
  assert.equal(new URL(p.url()).searchParams.get("chave-b"), NEW); ok("redirecionamento real (Supabase): " + p.url().slice(base.length));
}
await browser.close(); srv.close();
