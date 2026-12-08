#!/usr/bin/env python3
"""Produção de uma empresa no E2EE (Render). Faz o papel do "site da empresa": recebe a chave que o banco gera e a usa.
  POST /e2ee/<DELIVERY_SECRET>   o banco entrega {key_id, private_key, api_token}; é esta URL que se cadastra no site como produção
  GET  /e2ee/<DELIVERY_SECRET>/status   estado no navegador (sem x-admin-key)
  GET  /status                   (x-admin-key) diz se há chave carregada
  POST /envio/abrir | /envio/enviar   modo envio: chave de uso único dos dois lados (ver README); GET /inbox (x-admin-key) lista o recebido
  POST /enc {"destino","mensagem"} (x-admin-key) -> {"cifrado": base64}   cifra e assina com a chave desta empresa
  POST /dec {"cifrado"}            (x-admin-key) -> {"mensagem","assinado_por"}
Env: PORT, DELIVERY_SECRET, ADMIN_KEY, SUPABASE_URL, SUPABASE_ANON, DEVICE_ID (opcional),
     ENVIO_KEY (opcional, x-send-key do app), RENDER_API_KEY + RENDER_SERVICE_ID (opcional: guarda a chave nas env vars do Render para sobreviver a reinícios)
shortcut: sem RENDER_API_KEY a chave fica só na memória e some quando o plano free dorme/reinicia; use as env vars acima para persistir."""
import os, sys, json, hmac, base64, time, collections, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import e2ee

E = os.environ.get
# "tabela da empresa" (seed da camada de troca de letras): fica aqui na produção, nunca vai ao Supabase; cada mensagem enviada por esta produção a usa
TABELA = bytes.fromhex(E("E2EE_TABELA")) if E("E2EE_TABELA") else os.urandom(32)
estado = {"priv": None, "key_id": None, "token": None}
efemeras = {}                          # eph_id -> (privada, expira): chave de uso único do modo envio, só na memória
caixa = collections.deque(maxlen=50)   # mensagens recebidas no modo envio (shortcut: só em memória; troque por seu processamento real)

def carregar(priv_text, token):  # confere que a privada bate com o id do arquivo e guarda
    priv = e2ee.priv_parse(priv_text); kid = e2ee.key_id(e2ee.load(priv)[4])
    if not priv_text.startswith(f"E2EE-PRIV-{kid}"): raise ValueError("a privada não confere com o key_id")
    estado.update(priv=priv, key_id=kid, token=token); return kid

def persistir(priv_text, token):  # as env vars do Render são o cofre; isto reinicia o serviço e ele recarrega no boot
    if not (E("RENDER_API_KEY") and E("RENDER_SERVICE_ID")): return False
    for k, v in (("E2EE_PRIVATE_KEY", priv_text), ("E2EE_API_TOKEN", token), ("E2EE_TABELA", TABELA.hex())):
        r = urllib.request.Request(f"https://api.render.com/v1/services/{E('RENDER_SERVICE_ID')}/env-vars/{k}", method="PUT",
            data=json.dumps({"value": v}).encode(), headers={"Authorization": "Bearer " + E("RENDER_API_KEY"), "Content-Type": "application/json"})
        urllib.request.urlopen(r, timeout=20).read()
    return True

def rpc(fn, **a):
    r = urllib.request.Request(E("SUPABASE_URL", "").rstrip("/") + "/rest/v1/rpc/" + fn, data=json.dumps(a).encode(),
        headers={"apikey": E("SUPABASE_ANON", ""), "Authorization": "Bearer " + E("SUPABASE_ANON", ""), "Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=30) as f: return json.loads(f.read())

def abrir_envio():  # o servidor cria uma chave só para este envio e entrega a pública ao app
    agora = time.time()
    for k in [k for k, (_, t) in efemeras.items() if t < agora]: efemeras.pop(k, None)
    if len(efemeras) >= 200: raise PermissionError("muitos envios abertos, tente em instantes")
    priv, pub = e2ee.gen(); eid = e2ee.key_id(pub); efemeras[eid] = (priv, agora + 120)
    return {"eph_id": eid, "pub": base64.b64encode(pub).decode()}

def receber_envio(b):  # a chave do servidor é removida ANTES de decifrar: uma tentativa por chave, sucesso ou não
    ent = efemeras.pop(b["eph_id"], None)
    if not ent or ent[1] < time.time(): raise PermissionError("chave de envio expirada ou já usada")
    signer = base64.b64decode(b["signer_pub"])  # a chave do app também é de uso único e não está em nenhum registro
    try: sid, msg = e2ee.decrypt(base64.b64decode(b["cifrado"]), ent[0], lambda i: signer if i == e2ee.key_id(signer) else None)
    except Exception: raise ValueError("mensagem inválida ou adulterada")
    caixa.append({"quando": int(time.time()), "chave_unica": sid, "mensagem": msg.decode()})
    return {"ok": True}

DEV = lambda: E("DEVICE_ID", "render-producao")

def pronto():  # a produção também é um portador da chave: registra o uso e recusa se estiver banida/revogada
    if not estado["priv"]: raise PermissionError("nenhuma chave carregada: o banco ainda não entregou")
    st = rpc("use_key", p_key_id=estado["key_id"], p_device=DEV())
    if st == "regenerated": raise PermissionError("chave regenerada: aguardando a entrega da chave nova")
    if st != "ok": raise PermissionError("chave recusada pelo registro: " + str(st))
    return estado["priv"]

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, obj):
        b = json.dumps(obj, ensure_ascii=False).encode(); self.send_response(code)
        self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def corpo(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 1_000_000: raise ValueError("corpo grande demais")
        return json.loads(self.rfile.read(n) or b"{}")
    def admin(self):
        k = E("ADMIN_KEY")
        if not k: self.send(503, {"erro": "ADMIN_KEY não configurada"}); return False
        if not hmac.compare_digest(self.headers.get("x-admin-key", ""), k): self.send(401, {"erro": "não autorizado"}); return False
        return True
    def do_GET(self):
        if self.path == "/health": return self.send(200, {"ok": True})
        s = E("DELIVERY_SECRET")  # a URL secreta de entrega também serve para consultar o estado no navegador
        if s and hmac.compare_digest(self.path, f"/e2ee/{s}/status"): return self.send(200, {"chave_carregada": bool(estado["priv"]), "key_id": estado["key_id"]})
        if self.path == "/inbox" and self.admin(): return self.send(200, {"mensagens": list(caixa)})
        if self.path == "/status" and self.admin(): self.send(200, {"chave_carregada": bool(estado["priv"]), "key_id": estado["key_id"]})
        elif self.path not in ("/status", "/inbox"): self.send(404, {"erro": "não encontrado"})
    def do_POST(self):
        try:
            if self.path.startswith("/e2ee/"):  # a URL secreta é a autenticação de quem entrega a chave
                s = E("DELIVERY_SECRET")
                if not s or not hmac.compare_digest(self.path[6:], s): return self.send(404, {"erro": "não encontrado"})
                b = self.corpo(); t = b.get("private_key", "")
                kid = carregar(t, b.get("api_token", ""))
                if b.get("key_id") != kid: raise ValueError("key_id não confere")
                return self.send(200, {"ok": True, "key_id": kid, "persistida": persistir(t, b.get("api_token", ""))})
            if self.path in ("/envio/abrir", "/envio/enviar"):
                k = E("ENVIO_KEY")  # opcional: se definida, o app precisa mandá-la em x-send-key
                if k and not hmac.compare_digest(self.headers.get("x-send-key", ""), k): return self.send(401, {"erro": "não autorizado"})
                return self.send(200, abrir_envio() if self.path == "/envio/abrir" else receber_envio(self.corpo()))
            if self.path not in ("/enc", "/dec"): return self.send(404, {"erro": "não encontrado"})
            if not self.admin(): return
            b = self.corpo(); priv = pronto()
            if self.path == "/enc":
                rows = rpc("get_pub", p_token=estado["token"], p_company=b["destino"], p_device=DEV())
                if not rows: return self.send(404, {"erro": "empresa sem chave ativa"})
                blob = e2ee.encrypt(b["mensagem"].encode(), base64.b64decode(rows[0]["pub"]), priv, TABELA)
                return self.send(200, {"cifrado": base64.b64encode(blob).decode()})
            def lookup(i):
                r = rpc("lookup_key", p_token=estado["token"], p_key_id=i, p_device=DEV())
                return base64.b64decode(r[0]["pub"]) if r and r[0]["status"] == "active" else None
            sid, msg = e2ee.decrypt(base64.b64decode(b["cifrado"]), priv, lookup)
            self.send(200, {"mensagem": msg.decode(), "assinado_por": sid})
        except PermissionError as e: self.send(403, {"erro": str(e)})
        except (ValueError, KeyError, json.JSONDecodeError) as e: self.send(400, {"erro": str(e)})
        except Exception as e: self.send(500, {"erro": type(e).__name__})

if __name__ == "__main__":
    if E("E2EE_PRIVATE_KEY"):
        try: carregar(E("E2EE_PRIVATE_KEY"), E("E2EE_API_TOKEN", ""))
        except Exception as e: print("chave guardada inválida:", e)
    ThreadingHTTPServer(("0.0.0.0", int(E("PORT", "8080"))), H).serve_forever()
