import sys, json, threading, base64, os, subprocess, tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import e2ee
A, apub = e2ee.gen(); B, bpub = e2ee.gen()
revoked = set(); regen = set()
class H(BaseHTTPRequestHandler):
    def log_message(*a): pass
    def do_POST(s):
        fn = s.path.rsplit("/", 1)[1]; b = json.loads(s.rfile.read(int(s.headers["Content-Length"])))
        pubs = {"acme": bpub, "beta": apub}
        if fn == "use_key": r = "regenerated" if b["p_key_id"] in regen else "banned" if b["p_key_id"] in revoked else "ok"
        elif fn == "get_pub": r = [{"key_id": "x", "pub": base64.b64encode(pubs[b["p_company"]]).decode()}]
        else: r = [{"pub": base64.b64encode(apub).decode(), "status": "active"}] if b["p_key_id"] == e2ee.key_id(apub) else []
        o = json.dumps(r).encode(); s.send_response(200); s.end_headers(); s.wfile.write(o)
srv = HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
d = tempfile.mkdtemp(); env = {**os.environ, "HOME": d}; C = ["python3", os.path.join(os.path.dirname(os.path.abspath(__file__)), "e2ee-conect.py")]
for n, p, q in (("a", A, apub), ("b", B, bpub)): open(f"{d}/{n}.key", "w").write(e2ee.priv_text(p, q))
def run(args, inp=b""): return subprocess.run(C + args, input=inp, capture_output=True, env=env)
url = f"http://127.0.0.1:{srv.server_port}"
run(["setup", url, "anon", "tok", f"{d}/a.key"]); c = run(["enc", "acme"], b"ola b"); assert c.returncode == 0, c.stderr
run(["setup", url, "anon", "tok", f"{d}/b.key"]); r = run(["dec"], c.stdout); assert r.stdout == b"ola b", r.stderr; print(r.stderr.decode().strip())
revoked.add(e2ee.key_id(bpub)); r = run(["dec"], c.stdout); assert r.returncode != 0 and b"banido" in r.stderr; print("revogada recusada:", r.stderr.decode().strip())
regen.add(e2ee.key_id(apub)); run(["setup", url, "anon", "tok", f"{d}/a.key"]); r = run(["enc", "acme"], b"x")
assert r.returncode != 0 and b"foi regenerada, saia do app e entre de novo" in r.stderr and b"one mapas officeal" in r.stderr and b"banido" not in r.stderr; print("regenerada: aviso sem ban")
