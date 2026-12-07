import sys, os, json, threading, base64, urllib.request, urllib.error, subprocess, time
from http.server import BaseHTTPRequestHandler, HTTPServer
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."); sys.path.insert(0, R); import e2ee
A, apub = e2ee.gen(); B, bpub = e2ee.gen()   # A = esta produção ("acme"), B = outra empresa ("beta")
class Reg(BaseHTTPRequestHandler):  # registro falso
    def log_message(*a): pass
    def do_POST(s):
        fn = s.path.rsplit("/", 1)[1]; b = json.loads(s.rfile.read(int(s.headers["Content-Length"])))
        pubs = {e2ee.key_id(apub): apub, e2ee.key_id(bpub): bpub}
        if fn == "use_key": r = "ok"
        elif fn == "get_pub": r = [{"key_id": "x", "pub": base64.b64encode(bpub).decode()}]
        else: r = [{"pub": base64.b64encode(pubs[b["p_key_id"]]).decode(), "status": "active"}] if b["p_key_id"] in pubs else []
        o = json.dumps(r).encode(); s.send_response(200); s.end_headers(); s.wfile.write(o)
reg = HTTPServer(("127.0.0.1", 0), Reg); threading.Thread(target=reg.serve_forever, daemon=True).start()
env = {**os.environ, "PORT": "18765", "DELIVERY_SECRET": "segredo-entrega", "ADMIN_KEY": "adm", "SUPABASE_URL": f"http://127.0.0.1:{reg.server_port}", "SUPABASE_ANON": "anon"}
p = subprocess.Popen([sys.executable, os.path.join(R, "producao", "app.py")], env=env); time.sleep(1.5)
def call(path, body=None, adm=True, method="POST"):
    r = urllib.request.Request("http://127.0.0.1:18765" + path, method=method, data=None if body is None else json.dumps(body).encode(), headers={"x-admin-key": "adm"} if adm else {})
    try:
        with urllib.request.urlopen(r) as f: return f.status, json.loads(f.read())
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read())
try:
    ptxt = e2ee.priv_text(A, apub); kid = e2ee.key_id(apub)
    assert call("/e2ee/errado", {"key_id": kid, "private_key": ptxt}, adm=False)[0] == 404          # URL secreta errada
    assert call("/enc", {"destino": "beta", "mensagem": "x"})[0] == 403                              # sem chave ainda
    assert call("/e2ee/segredo-entrega", {"key_id": "0" * 32, "private_key": ptxt}, adm=False)[0] == 400  # id que não bate
    assert call("/e2ee/segredo-entrega", {"key_id": kid, "private_key": ptxt, "api_token": "tok"}, adm=False)[0] == 200
    assert call("/status", adm=True, method="GET")[1]["key_id"] == kid
    assert call("/e2ee/segredo-entrega/status", adm=False, method="GET")[1]["key_id"] == kid and call("/e2ee/outro/status", adm=False, method="GET")[0] == 404
    assert call("/enc", {"destino": "beta", "mensagem": "x"}, adm=False)[0] == 401                   # sem x-admin-key
    c, r = call("/enc", {"destino": "beta", "mensagem": "olá beta"}); assert c == 200, r
    sid, msg = e2ee.decrypt(base64.b64decode(r["cifrado"]), B, lambda i: apub if i == kid else None); assert msg == "olá beta".encode() and sid == kid
    blob = e2ee.encrypt("resposta".encode(), apub, B)   # B cifra para A; A decifra aqui e confere a assinatura de B
    c, r = call("/dec", {"cifrado": base64.b64encode(blob).decode()}); assert c == 200 and r["mensagem"] == "resposta" and r["assinado_por"] == e2ee.key_id(bpub), r
    # modo envio: chave de uso único dos dois lados, sem registro e sem chave carregada
    def post(path, body): return call(path, body, adm=False)
    kA, kApub = e2ee.gen(); c, a = post("/envio/abrir", {}); assert c == 200, a
    blob = e2ee.encrypt("segredo do envio".encode(), base64.b64decode(a["pub"]), kA)
    env = {"eph_id": a["eph_id"], "signer_pub": base64.b64encode(kApub).decode(), "cifrado": base64.b64encode(blob).decode()}
    assert post("/envio/enviar", env)[0] == 200
    assert post("/envio/enviar", env)[0] == 403                       # a chave do servidor já foi removida: não reusa
    assert call("/inbox", method="GET")[1]["mensagens"][0]["mensagem"] == "segredo do envio"
    c, a = post("/envio/abrir", {}); bad = dict(env, eph_id=a["eph_id"], cifrado=base64.b64encode(blob[:-1] + bytes([blob[-1] ^ 1])).decode())
    assert post("/envio/enviar", bad)[0] == 400 and post("/envio/enviar", dict(bad, cifrado=env["cifrado"]))[0] == 403  # falhou uma vez: chave queimada
    print("ok: modo envio (uso único, não reaproveita a chave)")
    print("ok: entrega, validações e cifrar e decifrar com assinatura")
finally: p.terminate()
