"""Lê o cifrado que o teste Kotlin gravou e confere que o Python decifra e verifica a assinatura."""
import base64, os, sys, tempfile, e2ee
f = os.path.join(tempfile.gettempdir(), "kotlin_blob.txt")
if not os.path.exists(f): sys.exit("rode antes: cd android && gradle :app:testDebugUnitTest")
v = dict(l.split("=", 1) for l in open(f).read().split())
d = {k: base64.b64decode(x) for k, x in v.items()}
sid, msg = e2ee.decrypt(d["blob"], d["b_priv"], lambda i: d["a_pub"] if i == e2ee.key_id(d["a_pub"]) else None)
assert msg == b"do kotlin", msg
print("ok: Python decifrou o que o Kotlin cifrou")
