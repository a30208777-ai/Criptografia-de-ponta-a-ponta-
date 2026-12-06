#!/usr/bin/env python3
"""E2EE híbrido pós-quântico sem RSA, com assinatura do remetente.
Troca de chaves: X25519 + ML-KEM-1024. Assinatura: Ed25519 + ML-DSA-65 (ambas devem valer).
Uso: e2ee.py keygen NOME | enc MINHA.key DEST.pub < msg > c | dec MINHA.key REMETENTE.pub < c | test"""
import sys, os, struct, base64, hashlib
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey, MLKEM1024PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305, AESGCMSIV
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization as S

RAW = dict(encoding=S.Encoding.Raw, format=S.PublicFormat.Raw)
RAWPRIV = (S.Encoding.Raw, S.PrivateFormat.Raw, S.NoEncryption())
# pub = x25519 32 | mlkem 1568 | ed25519 32 | mldsa 1952 ; priv = 32 | seed 64 | 32 | seed 32
PUB_LEN, HEAD, SIG = 3584, 1600, 64 + 3309

def key_id(pub): return hashlib.sha256(pub).hexdigest()[:32]

def gen():
    x, m, e, d = X25519PrivateKey.generate(), MLKEM1024PrivateKey.generate(), Ed25519PrivateKey.generate(), MLDSA65PrivateKey.generate()
    priv = x.private_bytes(*RAWPRIV) + m.private_bytes_raw() + e.private_bytes(*RAWPRIV) + d.private_bytes_raw()
    return priv, load(priv)[4]

def load(p):
    x, m = X25519PrivateKey.from_private_bytes(p[:32]), MLKEM1024PrivateKey.from_seed_bytes(p[32:96])
    e, d = Ed25519PrivateKey.from_private_bytes(p[96:128]), MLDSA65PrivateKey.from_seed_bytes(p[128:160])
    pub = x.public_key().public_bytes(**RAW) + m.public_key().public_bytes_raw() + e.public_key().public_bytes(**RAW) + d.public_key().public_bytes_raw()
    return x, m, e, d, pub

# Formato texto: o prefixo E2EE-PRIV-<id> permite achar a chave se ela vazar (ex.: busca no GitHub).
def priv_text(priv, pub): return f"E2EE-PRIV-{key_id(pub)}\n{base64.b64encode(priv).decode()}\n"
def priv_parse(t): return base64.b64decode(t.split()[1])
def pub_text(pub): return base64.b64encode(pub).decode() + "\n"
def pub_parse(t): return base64.b64decode(t.strip())

def keys(ss, salt):
    k = HKDF(hashes.SHA512(), 128, salt, b"e2ee-v3-pq").derive(ss)
    return k[:32], k[32:64], k[64:96], k[96:]

def perm(n, key):
    ks = Cipher(algorithms.ChaCha20(key, b"\0" * 16), mode=None).encryptor().update(b"\0" * 4 * n)
    p = list(range(n))
    for i in range(n - 1, 0, -1):
        j = struct.unpack_from("<I", ks, 4 * i)[0] % (i + 1)
        p[i], p[j] = p[j], p[i]
    return p

def scramble(d, key):
    p = perm(len(d), key); return bytes(d[i] for i in p)

def unscramble(d, key):
    p = perm(len(d), key); o = bytearray(len(d))
    for pos, i in enumerate(p): o[i] = d[pos]
    return bytes(o)

LAYERS = (AESGCM, ChaCha20Poly1305, AESGCMSIV)

def sig_input(dst_pub, msg): return b"e2ee-sig-v3" + hashlib.sha256(dst_pub).digest() + msg

def encrypt(msg, dst_pub, my_priv):
    _, _, ed, dsa, my_pub = load(my_priv)
    si = sig_input(dst_pub, msg)
    inner = bytes.fromhex(key_id(my_pub)) + ed.sign(si) + dsa.sign(si) + msg  # assina antes de cifrar
    eph = X25519PrivateKey.generate(); eph_pub = eph.public_key().public_bytes(**RAW)
    ss_pq, ct = MLKEM1024PublicKey.from_public_bytes(dst_pub[32:1600]).encapsulate()
    ss_x = eph.exchange(X25519PublicKey.from_public_bytes(dst_pub[:32]))
    head = eph_pub + ct
    k1, k2, k3, ks = keys(ss_x + ss_pq, head + dst_pub)
    d = scramble(inner, ks)
    for L, k in zip(LAYERS, (k1, k2, k3)):
        n = os.urandom(12); d = n + L(k).encrypt(n, d, head)
    return head + d

def decrypt(blob, my_priv, lookup):
    """lookup(key_id_hex) -> pub do remetente (ou None). Retorna (key_id_remetente, msg)."""
    x, m, _, _, my_pub = load(my_priv)
    head, d = blob[:HEAD], blob[HEAD:]
    ss_x = x.exchange(X25519PublicKey.from_public_bytes(head[:32]))
    k1, k2, k3, ks = keys(ss_x + m.decapsulate(head[32:]), head + my_pub)
    for L, k in reversed(list(zip(LAYERS, (k1, k2, k3)))):
        d = L(k).decrypt(d[:12], d[12:], head)  # InvalidTag se adulterado
    inner = unscramble(d, ks)
    sid, ed_sig, dsa_sig, msg = inner[:16].hex(), inner[16:80], inner[80:16 + SIG], inner[16 + SIG:]
    spub = lookup(sid)
    if spub is None or key_id(spub) != sid: raise ValueError("remetente desconhecido")
    si = sig_input(my_pub, msg)
    Ed25519PublicKey.from_public_bytes(spub[1600:1632]).verify(ed_sig, si)
    MLDSA65PublicKey.from_public_bytes(spub[1632:]).verify(dsa_sig, si)
    return sid, msg

def selftest():
    a, apub = gen(); b, bpub = gen(); c, cpub = gen()
    look = lambda i: {key_id(apub): apub, key_id(cpub): cpub}.get(i)
    for m in (b"", b"a", "Olá, mundo! ção".encode(), os.urandom(5000)):
        assert decrypt(encrypt(m, bpub, a), b, look) == (key_id(apub), m)
    def falha(fn, nome):
        try: fn()
        except Exception as e: return
        raise SystemExit("FALHA: " + nome)
    x = bytearray(encrypt(b"segredo", bpub, a)); x[-1] ^= 1
    falha(lambda: decrypt(bytes(x), b, look), "adulteração aceita")
    falha(lambda: decrypt(encrypt(b"x", bpub, a), c, look), "chave errada aceita")
    falha(lambda: decrypt(encrypt(b"x", bpub, a), b, lambda i: None), "remetente desconhecido aceito")
    falha(lambda: decrypt(encrypt(b"x", bpub, a), b, lambda i: cpub if i == key_id(apub) else None), "assinatura falsa aceita")
    print("ok")

if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["test"]: selftest()
    elif a[:1] == ["keygen"]:
        priv, pub = gen()
        open(a[1] + ".key", "w").write(priv_text(priv, pub)); os.chmod(a[1] + ".key", 0o600)
        open(a[1] + ".pub", "w").write(pub_text(pub)); print(key_id(pub))
    elif a[:1] == ["enc"]:
        sys.stdout.buffer.write(encrypt(sys.stdin.buffer.read(), pub_parse(open(a[2]).read()), priv_parse(open(a[1]).read())))
    elif a[:1] == ["dec"]:
        sp = pub_parse(open(a[2]).read())
        sid, msg = decrypt(sys.stdin.buffer.read(), priv_parse(open(a[1]).read()), lambda i: sp)
        sys.stderr.write(f"assinado por {sid}\n"); sys.stdout.buffer.write(msg)
    else: print(__doc__)
