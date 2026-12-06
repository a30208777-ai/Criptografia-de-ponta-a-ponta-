#!/usr/bin/env python3
"""Cron do Render (a cada 5 min): procura chaves privadas E2EE vazadas no GitHub público e, se achar,
chama a Edge Function "internet-explorer-render" do Supabase, que revoga, rotaciona e avisa o dono.
Env: GITHUB_TOKEN (PAT sem escopos), FUNCTION_URL, RENDER_SECRET, OWN_REPO (ignorado na busca)
shortcut: só varre a busca de código do GitHub (default branch de repos públicos); outras fontes ainda não."""
import os, re, sys, json, urllib.request, urllib.parse

ID_RE = re.compile(r"E2EE-PRIV-([0-9a-f]{32})")

def http(method, url, body=None, headers=None):
    r = urllib.request.Request(url, method=method, headers=headers or {}, data=json.dumps(body).encode() if body is not None else None)
    with urllib.request.urlopen(r, timeout=30) as f: return f.read()

def gh(url, accept):
    return http("GET", url, headers={"Authorization": "Bearer " + os.environ["GITHUB_TOKEN"], "Accept": accept, "X-GitHub-Api-Version": "2022-11-28"})

def privates_in(text, key_id=None):
    """(id, base64) de cada chave completa no texto: linha E2EE-PRIV-<id> seguida do base64 de 160 bytes (216 chars)."""
    return [(m.group(1), m.group(2)) for m in re.finditer(r"E2EE-PRIV-([0-9a-f]{32})\s+([A-Za-z0-9+/]{214}={0,2})", text)
            if key_id in (None, m.group(1))]

def scan(fetch_search=None, fetch_file=None):
    search = fetch_search or (lambda page: json.loads(gh("https://api.github.com/search/code?per_page=100&page=%d&q=%s" % (page, urllib.parse.quote('"E2EE-PRIV-"')),
                                                         "application/vnd.github.text-match+json")))
    getfile = fetch_file or (lambda item: gh(item["url"], "application/vnd.github.raw").decode("utf-8", "replace"))
    found = {}
    for page in (1, 2, 3):
        items = search(page).get("items", [])
        for it in items:
            if it["repository"]["full_name"] == os.environ.get("OWN_REPO"): continue
            frag = " ".join(m.get("fragment", "") for m in it.get("text_matches", []))
            if not ID_RE.search(frag): continue  # só baixa o arquivo se o trecho tem um id de verdade (não "{key_id}")
            for kid, b64 in privates_in(getfile(it)):
                found.setdefault(kid, {"key_id": kid, "private_key_b64": b64, "url": it["html_url"]})
        if len(items) < 100: break
    return list(found.values())

def run():
    """Uma varredura. Retorna {"encontradas": n, "resultados": [...]}; a função nunca devolve chaves privadas."""
    findings = scan()
    if not findings: return {"encontradas": 0, "resultados": []}
    out = http("POST", os.environ["FUNCTION_URL"], {"findings": findings}, {"Content-Type": "application/json", "x-render-secret": os.environ["RENDER_SECRET"]})
    return {"encontradas": len(findings), "resultados": json.loads(out)["results"]}

def main():
    print(json.dumps(run(), ensure_ascii=False))

if __name__ == "__main__":
    try: main()
    except Exception as e: sys.exit(f"erro: {type(e).__name__}: {e}")
