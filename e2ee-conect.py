#!/usr/bin/env python3
"""Cliente E2EE que usa o registro de chaves no Supabase.
  e2ee-conect.py setup SUPABASE_URL ANON_KEY TOKEN_DA_EMPRESA MINHA.key
  e2ee-conect.py enc EMPRESA_DESTINO < msg > cifrado
  e2ee-conect.py dec < cifrado
Chave privada revogada => o IP é banido e a operação é recusada."""
import sys, os, json, base64, urllib.request
import e2ee

CFG = os.path.expanduser("~/.e2ee.json")

def rpc(cfg, fn, **args):
    r = urllib.request.Request(cfg["url"].rstrip("/") + "/rest/v1/rpc/" + fn, data=json.dumps(args).encode(),
                               headers={"apikey": cfg["anon"], "Authorization": "Bearer " + cfg["anon"], "Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=30) as f: return json.loads(f.read())

def meu(cfg):
    priv = e2ee.priv_parse(open(cfg["key"]).read())
    kid = e2ee.key_id(e2ee.load(priv)[4])
    if rpc(cfg, "use_key", p_key_id=kid) != "ok": sys.exit("chave revogada: este IP foi banido do e2ee")
    return priv

def main(a):
    if a[:1] == ["setup"]:
        fd = os.open(CFG, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f: json.dump({"url": a[1], "anon": a[2], "token": a[3], "key": os.path.abspath(a[4])}, f)
        return
    cfg = json.load(open(CFG)); priv = meu(cfg)
    if a[:1] == ["enc"]:
        rows = rpc(cfg, "get_pub", p_token=cfg["token"], p_company=a[1])
        if not rows: sys.exit("empresa sem chave ativa")
        sys.stdout.buffer.write(e2ee.encrypt(sys.stdin.buffer.read(), base64.b64decode(rows[0]["pub"]), priv))
    elif a[:1] == ["dec"]:
        def lookup(i):
            r = rpc(cfg, "lookup_key", p_token=cfg["token"], p_key_id=i)
            return base64.b64decode(r[0]["pub"]) if r and r[0]["status"] == "active" else None
        sid, msg = e2ee.decrypt(sys.stdin.buffer.read(), priv, lookup)
        sys.stderr.write(f"assinado por {sid}\n"); sys.stdout.buffer.write(msg)
    else: print(__doc__)

if __name__ == "__main__": main(sys.argv[1:])
