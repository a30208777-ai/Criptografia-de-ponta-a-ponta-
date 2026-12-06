#!/usr/bin/env python3
"""E2EE híbrido pós-quântico sem RSA: X25519 + ML-KEM-1024 + HKDF + embaralhamento de bytes + 3 camadas AEAD.
Uso: e2ee.py keygen NOME | enc PUB_DESTINO.pub < msg > cifrado | dec PRIV.key < cifrado"""
import sys, os, struct
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey, MLKEM1024PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305, AESGCMSIV
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization as S

RAW = dict(encoding=S.Encoding.Raw, format=S.PublicFormat.Raw)

def keys(ss, salt):
    # ss = segredo X25519 + segredo ML-KEM: quebrar só um dos dois não basta
    k = HKDF(hashes.SHA512(), 128, salt, b"e2ee-v2-pq").derive(ss)
    return k[:32], k[32:64], k[64:96], k[96:]

def gen():
    x, m = X25519PrivateKey.generate(), MLKEM1024PrivateKey.generate()
    return x.private_bytes(S.Encoding.Raw, S.PrivateFormat.Raw, S.NoEncryption()) + m.private_bytes_raw(), \
        x.public_key().public_bytes(**RAW) + m.public_key().public_bytes_raw()

def load(priv):
    x, m = X25519PrivateKey.from_private_bytes(priv[:32]), MLKEM1024PrivateKey.from_seed_bytes(priv[32:])
    return x, m, x.public_key().public_bytes(**RAW) + m.public_key().public_bytes_raw()

def perm(n, key):
    # permutação de n posições guiada por keystream ChaCha20 (Fisher-Yates)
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

def encrypt(msg, dst_pub):
    eph = X25519PrivateKey.generate(); eph_pub = eph.public_key().public_bytes(**RAW)
    ss_pq, ct = MLKEM1024PublicKey.from_public_bytes(dst_pub[32:]).encapsulate()
    ss_x = eph.exchange(X25519PublicKey.from_public_bytes(dst_pub[:32]))
    head = eph_pub + ct
    k1, k2, k3, ks = keys(ss_x + ss_pq, head + dst_pub)
    d = scramble(msg, ks)
    for L, k in zip(LAYERS, (k1, k2, k3)):
        n = os.urandom(12); d = n + L(k).encrypt(n, d, head)
    return head + d

def decrypt(blob, priv):
    x, m, dst_pub = load(priv)
    head, d = blob[:1600], blob[1600:]
    ss_x = x.exchange(X25519PublicKey.from_public_bytes(head[:32]))
    k1, k2, k3, ks = keys(ss_x + m.decapsulate(head[32:]), head + dst_pub)
    for L, k in reversed(list(zip(LAYERS, (k1, k2, k3)))):
        d = L(k).decrypt(d[:12], d[12:], head)  # lança InvalidTag se adulterado
    return unscramble(d, ks)

def selftest():
    sk, pub = gen()
    for m in (b"", b"a", "Olá, mundo! ção".encode(), os.urandom(5000)):
        assert decrypt(encrypt(m, pub), sk) == m
    c = bytearray(encrypt(b"segredo", pub)); c[-1] ^= 1
    try: decrypt(bytes(c), sk); raise SystemExit("FALHA: adulteração aceita")
    except Exception as e: assert type(e).__name__ == "InvalidTag"
    try: decrypt(encrypt(b"x", pub), gen()[0]); raise SystemExit("FALHA")
    except Exception as e: assert type(e).__name__ == "InvalidTag"
    print("ok")

if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["test"]: selftest()
    elif a[:1] == ["keygen"]:
        sk, pub = gen()
        open(a[1] + ".key", "wb").write(sk); os.chmod(a[1] + ".key", 0o600)
        open(a[1] + ".pub", "wb").write(pub)
    elif a[:1] == ["enc"]: sys.stdout.buffer.write(encrypt(sys.stdin.buffer.read(), open(a[1], "rb").read()))
    elif a[:1] == ["dec"]:
        sys.stdout.buffer.write(decrypt(sys.stdin.buffer.read(), open(a[1], "rb").read()))
    else: print(__doc__)
