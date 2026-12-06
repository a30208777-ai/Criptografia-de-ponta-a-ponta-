#!/usr/bin/env python3
"""E2EE sem RSA: X25519 + HKDF + embaralhamento de bytes + 3 camadas AEAD.
Uso: e2ee.py keygen NOME | enc PUB_DESTINO.pub < msg > cifrado | dec PRIV.key < cifrado"""
import sys, os, struct
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305, AESGCMSIV
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization as S

RAW = dict(encoding=S.Encoding.Raw, format=S.PublicFormat.Raw)

def keys(shared, eph_pub, dst_pub):
    # 4 chaves independentes (3 camadas + embaralhamento), amarradas às duas chaves públicas
    k = HKDF(hashes.SHA512(), 128, eph_pub + dst_pub, b"e2ee-v1").derive(shared)
    return k[:32], k[32:64], k[64:96], k[96:]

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

def encrypt(msg, dst_pub_raw):
    eph = X25519PrivateKey.generate(); eph_pub = eph.public_key().public_bytes(**RAW)
    shared = eph.exchange(X25519PublicKey.from_public_bytes(dst_pub_raw))
    k1, k2, k3, ks = keys(shared, eph_pub, dst_pub_raw)
    d = scramble(msg, ks)
    for L, k in zip(LAYERS, (k1, k2, k3)):
        n = os.urandom(12); d = n + L(k).encrypt(n, d, eph_pub)
    return eph_pub + d

def decrypt(blob, priv):
    eph_pub, d = blob[:32], blob[32:]
    dst_pub = priv.public_key().public_bytes(**RAW)
    shared = priv.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    k1, k2, k3, ks = keys(shared, eph_pub, dst_pub)
    for L, k in reversed(list(zip(LAYERS, (k1, k2, k3)))):
        d = L(k).decrypt(d[:12], d[12:], eph_pub)  # lança InvalidTag se adulterado
    return unscramble(d, ks)

def selftest():
    sk = X25519PrivateKey.generate(); pub = sk.public_key().public_bytes(**RAW)
    for m in (b"", b"a", "Olá, mundo! ção".encode(), os.urandom(5000)):
        assert decrypt(encrypt(m, pub), sk) == m
    c = bytearray(encrypt(b"segredo", pub)); c[-1] ^= 1
    try: decrypt(bytes(c), sk); raise SystemExit("FALHA: adulteração aceita")
    except Exception as e: assert type(e).__name__ == "InvalidTag"
    try: decrypt(encrypt(b"x", pub), X25519PrivateKey.generate()); raise SystemExit("FALHA")
    except Exception as e: assert type(e).__name__ == "InvalidTag"
    print("ok")

if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["test"]: selftest()
    elif a[:1] == ["keygen"]:
        sk = X25519PrivateKey.generate()
        open(a[1] + ".key", "wb").write(sk.private_bytes(S.Encoding.Raw, S.PrivateFormat.Raw, S.NoEncryption()))
        os.chmod(a[1] + ".key", 0o600)
        open(a[1] + ".pub", "wb").write(sk.public_key().public_bytes(**RAW))
    elif a[:1] == ["enc"]: sys.stdout.buffer.write(encrypt(sys.stdin.buffer.read(), open(a[1], "rb").read()))
    elif a[:1] == ["dec"]:
        sys.stdout.buffer.write(decrypt(sys.stdin.buffer.read(), X25519PrivateKey.from_private_bytes(open(a[1], "rb").read())))
    else: print(__doc__)
