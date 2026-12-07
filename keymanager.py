#!/usr/bin/env python3
"""Roda no GitHub Actions. Chaves públicas no Supabase; privada só passa pela produção da empresa.
  keymanager.py create NOME EMAIL DELIVER_URL | rotate KEY_ID | scan | daily
Secrets do GitHub: só SUPABASE_URL e SUPABASE_SERVICE_KEY. SMTP e site_url ficam no Vault do Supabase
(smtp_host, smtp_port, smtp_user, smtp_pass, mail_from, site_url); variáveis de ambiente SMTP_HOST etc. têm prioridade."""
import os, sys, json, datetime, time, hashlib, secrets, smtplib, urllib.request, urllib.parse, urllib.error
from email.message import EmailMessage
import e2ee

def http(method, url, body=None, headers=None):
    r = urllib.request.Request(url, method=method, headers=headers or {}, data=json.dumps(body).encode() if body is not None else None)
    r.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(r, timeout=30) as f:
        t = f.read(); return json.loads(t) if t else None

def db(method, path, body=None):
    k = os.environ["SUPABASE_SERVICE_KEY"]
    return http(method, os.environ["SUPABASE_URL"].rstrip("/") + "/rest/v1/" + path, body,
                {"apikey": k, "Authorization": "Bearer " + k, "Prefer": "return=representation"})

def deliver(url, payload):  # True se a produção da empresa aceitou
    try: http("POST", url, payload); return True
    except Exception as e: print("entrega falhou:", type(e).__name__); return False

def conf(k):  # env tem prioridade; senão Vault via rpc mail_config (só service_role)
    if os.environ.get(k.upper()): return os.environ[k.upper()]
    if not hasattr(conf, "v"):
        sk = os.environ["SUPABASE_SERVICE_KEY"]
        conf.v = http("POST", os.environ["SUPABASE_URL"].rstrip("/") + "/rest/v1/rpc/mail_config", {}, {"apikey": sk, "Authorization": "Bearer " + sk})
    if k not in conf.v: sys.exit(f"falta '{k}' no Vault do Supabase (ou env {k.upper()})")
    return conf.v[k]

def mail(to, subject, body):
    m = EmailMessage(); m["From"], m["To"], m["Subject"] = conf("mail_from"), to, subject; m.set_content(body)
    with smtplib.SMTP(conf("smtp_host"), int(conf("smtp_port"))) as s:
        s.starttls(); s.login(conf("smtp_user"), conf("smtp_pass")); s.send_message(m)

def new_key(company_id, extra=None):
    priv, pub = e2ee.gen(); kid = e2ee.key_id(pub)
    db("POST", "keys", {"key_id": kid, "company_id": company_id, "pub": e2ee.pub_text(pub).strip()})
    return kid, {"key_id": kid, "private_key": e2ee.priv_text(priv, pub), **(extra or {})}

def create(name, email, url):
    token = secrets.token_urlsafe(32)
    c = db("POST", "companies", {"name": name, "email": email, "deliver_url": url,
                                 "token_hash": hashlib.sha256(token.encode()).hexdigest()})[0]
    kid, payload = new_key(c["id"], {"api_token": token})
    print("empresa criada:", name, "chave:", kid, "entregue:", deliver(url, payload))

def rotate(old_id):
    k = db("GET", "keys?key_id=eq." + urllib.parse.quote(old_id) + "&status=eq.active&select=company_id,companies(name,email,deliver_url)")
    if not k: return print("chave ativa não encontrada:", old_id)
    c = k[0]["companies"]
    db("PATCH", "keys?key_id=eq." + urllib.parse.quote(old_id), {"status": "revoked", "revoked_at": datetime.datetime.now(datetime.timezone.utc).isoformat()})
    new_id, payload = new_key(k[0]["company_id"])
    db("PATCH", "keys?key_id=eq." + urllib.parse.quote(old_id), {"replaced_by": new_id})  # o site usa isto no redirecionamento
    ok = deliver(c["deliver_url"], payload)
    site = conf("site_url")
    entrega = ("Uma nova chave foi criada e enviada para a sua produção." if ok else
               "Uma nova chave foi criada, mas não conseguimos entregá-la na sua produção.")
    mail(c["email"], "Sua chave E2EE foi encontrada exposta",
         f"Oi, sou o assistente de segurança da e2ee.\n\nEncontramos sua chave exposta na internet. {entrega}\n"
         f"Por motivo de segurança não posso enviá-la aqui. Entre no site: {site}\n\n"
         f"Todos os IPs que usarem esta chave antiga ({old_id}) serão banidos do e2ee.\n\n"
         "Agradeço a compreensão.\nNão responda a este e-mail.\n")
    print("rotacionada:", old_id, "->", new_id, "entregue:", ok)

def daily():  # fim do dia: troca a chave de toda empresa. Entrega primeiro; se a produção recusar, a chave antiga fica e tenta de novo amanhã
    falhas = 0
    for k in db("GET", "keys?status=eq.active&public_mode=eq.false&select=key_id,company_id,companies(name,deliver_url)"):
        old, c = k["key_id"], k["companies"]
        priv, pub = e2ee.gen(); new_id = e2ee.key_id(pub)
        if not deliver(c["deliver_url"], {"key_id": new_id, "private_key": e2ee.priv_text(priv, pub)}):
            print("diária: entrega recusada, mantendo", old); falhas += 1; continue
        q = "keys?key_id=eq." + urllib.parse.quote(old)
        db("PATCH", q, {"status": "revoked", "revoke_reason": "daily", "revoked_at": datetime.datetime.now(datetime.timezone.utc).isoformat()})
        db("POST", "keys", {"key_id": new_id, "company_id": k["company_id"], "pub": e2ee.pub_text(pub).strip()})
        db("PATCH", q, {"replaced_by": new_id})
        print("regenerada:", old, "->", new_id)
    if falhas: sys.exit(f"{falhas} empresa(s) não aceitaram a chave nova")

def exposta(key_id):  # shortcut: só varre o GitHub público; para outras fontes, dispare rotate manualmente
    q = urllib.parse.quote(f'"E2EE-PRIV-{key_id}"')
    r = http("GET", "https://api.github.com/search/code?q=" + q,
             headers={"Authorization": "Bearer " + os.environ["GITHUB_TOKEN"], "Accept": "application/vnd.github+json"})
    return any(i["repository"]["full_name"] != os.environ.get("GITHUB_REPOSITORY") for i in r["items"])

def scan():
    for k in db("GET", "keys?status=eq.active&select=key_id"):
        try: achou = exposta(k["key_id"])
        except urllib.error.HTTPError as e:
            if e.code != 429: raise
            print("busca limitada pelo GitHub (429), pulando", k["key_id"]); time.sleep(int(e.headers.get("Retry-After", 30))); continue
        if achou: rotate(k["key_id"])
        time.sleep(7)  # limite da busca de código

if __name__ == "__main__":
    a = sys.argv[1:]
    {"create": lambda: create(*a[1:4]), "rotate": lambda: rotate(a[1]), "scan": scan, "daily": daily}.get(a[0], lambda: print(__doc__))()
