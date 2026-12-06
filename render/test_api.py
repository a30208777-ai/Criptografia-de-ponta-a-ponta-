import os, sys, json, threading, urllib.request, urllib.error, unittest
sys.path.insert(0, os.path.dirname(__file__)); sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from http.server import ThreadingHTTPServer
import api

class T(unittest.TestCase):
    @classmethod
    def setUpClass(c):
        os.environ["RENDER_SECRET"] = "s3"; api.scanner.run = lambda: {"encontradas": 0, "resultados": []}
        c.srv = ThreadingHTTPServer(("127.0.0.1", 0), api.H); threading.Thread(target=c.srv.serve_forever, daemon=True).start()
        c.u = f"http://127.0.0.1:{c.srv.server_port}"
    def call(self, path, method="GET", h=None):
        try:
            with urllib.request.urlopen(urllib.request.Request(self.u + path, method=method, headers=h or {}, data=b"" if method == "POST" else None)) as r: return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e: return e.code, json.loads(e.read())
    def test_health(self): self.assertEqual(self.call("/health"), (200, {"ok": True}))
    def test_scan_exige_segredo(self):
        self.assertEqual(self.call("/scan", "POST")[0], 401)
        self.assertEqual(self.call("/scan", "POST", {"x-render-secret": "errado"})[0], 401)
        self.assertEqual(self.call("/scan", "POST", {"x-render-secret": "s3"}), (200, {"encontradas": 0, "resultados": []}))
    def test_sem_secret_configurado(self):
        os.environ.pop("RENDER_SECRET"); self.assertEqual(self.call("/scan", "POST", {"x-render-secret": ""})[0], 503); os.environ["RENDER_SECRET"] = "s3"
if __name__ == "__main__": unittest.main()
