#!/usr/bin/env python3
"""API do vigia (Render, plano free). GET /health | POST /scan (header x-render-secret).
Também varre sozinha a cada 5 min enquanto o serviço estiver acordado; no plano free ele dorme após 15 min
sem tráfego, então chame POST /scan de fora a cada 5 min (ex.: cron-job.org) para manter a vigilância.
Env: PORT, RENDER_SECRET, GITHUB_TOKEN, FUNCTION_URL, OWN_REPO"""
import os, json, hmac, time, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import scanner

lock = threading.Lock()
last = {"quando": 0.0, "resp": None}

def varrer(min_gap=60):
    with lock:  # uma varredura por vez; resultado recente é reaproveitado (protege a cota de busca do GitHub)
        if last["resp"] is None or time.time() - last["quando"] >= min_gap:
            try: last["resp"] = scanner.run()
            except Exception as e: last["resp"] = {"erro": type(e).__name__}
            last["quando"] = time.time()
        return last["resp"]

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, obj):
        b = json.dumps(obj, ensure_ascii=False).encode(); self.send_response(code)
        self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self): self.send(200, {"ok": True}) if self.path == "/health" else self.send(404, {"erro": "não encontrado"})
    def do_POST(self):
        if self.path != "/scan": return self.send(404, {"erro": "não encontrado"})
        secret = os.environ.get("RENDER_SECRET")
        if not secret: return self.send(503, {"erro": "RENDER_SECRET não configurado"})
        if not hmac.compare_digest(self.headers.get("x-render-secret", ""), secret): return self.send(401, {"erro": "não autorizado"})
        self.send(200, varrer())

def loop():
    while True:
        if os.environ.get("RENDER_SECRET"): varrer(min_gap=240)
        time.sleep(300)

if __name__ == "__main__":
    threading.Thread(target=loop, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", 10000))), H).serve_forever()
