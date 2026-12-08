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

# --- 30 camadas novas (v4), aplicadas DENTRO das 3 cifras AEAD, na mensagem já assinada ---
# Camada 0: troca de letras. Cada byte vira um símbolo (ex.: a=π, A=÷) numa tabela embaralhada; o símbolo ocupa 2 bytes em UTF-8.
# Camadas 1..29: 9 tipos reversíveis (xor, soma, S-box, rotação de bits, embaralhar posições, inverter blocos, xor/soma encadeados, nibbles+xor)
# repetidos com chaves diferentes. A "tabela da empresa" (seed de 32 bytes) fica na produção de quem envia e viaja dentro do payload cifrado.
# shortcut: são camadas clássicas (ofuscação em profundidade): a segurança vem do KEM híbrido, das assinaturas e das 3 cifras AEAD, não destas camadas.
NCAM, SYM0 = 30, 0x0391

def ks_of(key, n): return Cipher(algorithms.ChaCha20(key, b"\0" * 16), mode=None).encryptor().update(b"\0" * n)

def cam_keys(ss, salt): return HKDF(hashes.SHA512(), 32 * NCAM, salt, b"e2ee-v4-camadas").derive(ss)

def letras(d, key, enc):
    tab = perm(256, key)
    if enc:
        o = bytearray()
        for b in d: c = SYM0 + tab[b]; o += bytes((0xC0 | c >> 6, 0x80 | c & 0x3F))
        return bytes(o)
    inv = [0] * 256
    for b, t in enumerate(tab): inv[t] = b
    if len(d) % 2: raise ValueError("camada de letras inválida")
    return bytes(inv[(((d[i] & 0x1F) << 6) | (d[i + 1] & 0x3F)) - SYM0] for i in range(0, len(d), 2))

def camada(t, d, key, enc):  # um dos 9 tipos reversíveis; d vazio passa direto dos dois lados
    n = len(d)
    if not n: return d
    if t == 4: return scramble(d, key) if enc else unscramble(d, key)
    k = ks_of(key, n)
    if t == 0: return bytes(a ^ b for a, b in zip(d, k))
    if t == 1: return bytes((a + b if enc else a - b) & 255 for a, b in zip(d, k))
    if t == 2:
        tab = perm(256, key)
        if not enc:
            inv = [0] * 256
            for b, x in enumerate(tab): inv[x] = b
            tab = inv
        return bytes(tab[a] for a in d)
    if t == 3: return bytes(((a << r | a >> (8 - r)) if enc else (a >> r | a << (8 - r))) & 255 for a, r in zip(d, (x & 7 for x in k)))
    if t == 5:
        b = 2 + k[0] % 15; return b"".join(d[i:i + b][::-1] for i in range(0, n, b))
    o, prev = bytearray(), k[0]
    if t == 6:
        for a in d: c = a ^ prev; o.append(c); prev = c if enc else a
    elif t == 7:
        for a in d: c = (a + prev) & 255 if enc else (a - prev) & 255; o.append(c); prev = c if enc else a
    else:
        for a, x in zip(d, k): o.append((((a << 4 | a >> 4) & 255) ^ x) if enc else ((((a ^ x) << 4) | ((a ^ x) >> 4)) & 255))
    return bytes(o)

def camadas(d, K, seed, enc):
    k0 = hashlib.sha256(seed + K[:32]).digest()
    ids = [(i, K[32 * i:32 * i + 32]) for i in range(1, NCAM)]
    if enc:
        d = letras(d, k0, True)
        for i, k in ids: d = camada((i - 1) % 9, d, k, True)
        return d
    for i, k in reversed(ids): d = camada((i - 1) % 9, d, k, False)
    return letras(d, k0, False)

def sig_input(dst_pub, msg): return b"e2ee-sig-v3" + hashlib.sha256(dst_pub).digest() + msg

def encrypt(msg, dst_pub, my_priv, tabela=None):
    _, _, ed, dsa, my_pub = load(my_priv)
    si = sig_input(dst_pub, msg)
    inner = bytes.fromhex(key_id(my_pub)) + ed.sign(si) + dsa.sign(si) + msg  # assina antes de cifrar
    eph = X25519PrivateKey.generate(); eph_pub = eph.public_key().public_bytes(**RAW)
    ss_pq, ct = MLKEM1024PublicKey.from_public_bytes(dst_pub[32:1600]).encapsulate()
    ss_x = eph.exchange(X25519PublicKey.from_public_bytes(dst_pub[:32]))
    head = eph_pub + ct
    k1, k2, k3, ks = keys(ss_x + ss_pq, head + dst_pub)
    seed = tabela or os.urandom(32)
    d = scramble(seed + camadas(inner, cam_keys(ss_x + ss_pq, head + dst_pub), seed, True), ks)
    for L, k in zip(LAYERS, (k1, k2, k3)):
        n = os.urandom(12); d = n + L(k).encrypt(n, d, head)
    return head + d

def decrypt(blob, my_priv, lookup):
    """lookup(key_id_hex) -> pub do remetente (ou None). Retorna (key_id_remetente, msg)."""
    x, m, _, _, my_pub = load(my_priv)
    head, d = blob[:HEAD], blob[HEAD:]
    ss_x = x.exchange(X25519PublicKey.from_public_bytes(head[:32]))
    ss = ss_x + m.decapsulate(head[32:])
    k1, k2, k3, ks = keys(ss, head + my_pub)
    for L, k in reversed(list(zip(LAYERS, (k1, k2, k3)))):
        d = L(k).decrypt(d[:12], d[12:], head)  # InvalidTag se adulterado
    d = unscramble(d, ks)
    inner = camadas(d[32:], cam_keys(ss, head + my_pub), d[:32], False)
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
